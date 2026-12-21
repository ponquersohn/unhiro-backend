"""Minimal async Microsoft Graph client: httpx transport, plain JSON out.

The msgraph SDK's model parser cost ~15 s of CPU per 999-row applications page
and blocked the event loop the parallel collection streams share. Graph JSON is
stable, so the collector maps it to its own dicts directly; low-volume callers
that were written against SDK models read it through `GraphObject`.
"""

import asyncio
import email.utils
import logging
import re
import time
from typing import Any, AsyncIterator, Dict, List, Optional

import httpcore
import httpx
from tenacity import (before_sleep_log, retry, retry_if_exception,
                      stop_after_attempt, wait_exponential)

logger = logging.getLogger(__name__)

GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"


class GraphError(Exception):
    """A non-2xx Graph response. `response_status_code` mirrors the SDK's ODataError."""

    def __init__(self, status: int, code: str = "", message: str = "", retry_after: Optional[float] = None):
        super().__init__(f"Graph {status} {code}: {message}".strip())
        self.response_status_code = status
        self.code = code
        self.message = message
        self.retry_after = retry_after


def _is_retryable_exception(exception: Exception) -> bool:
    """Retry timeouts, connection failures, 429 and 5xx; never 4xx authorization errors."""
    status = getattr(exception, "response_status_code", None) or getattr(exception, "status_code", None)
    if isinstance(status, int):
        return status == 429 or status >= 500
    if isinstance(exception, (httpx.ReadTimeout, httpx.ConnectTimeout)):
        return True
    # NetworkError covers ConnectError, ReadError (connection reset mid-response),
    # WriteError and CloseError — all safe to retry for these idempotent reads.
    if isinstance(exception, (httpx.NetworkError, httpx.RemoteProtocolError)):
        return True
    if isinstance(exception, (httpcore.NetworkError, httpcore.ReadTimeout, httpcore.ConnectTimeout)):
        return True
    if isinstance(exception, httpx.HTTPStatusError):
        return exception.response.status_code >= 500 or exception.response.status_code == 429
    return False


# Graph ends an HTTP/2 connection now and then (GOAWAY). Every request still on it fails
# together, and is sent again at once on a new connection: no warning, no backoff, and
# not one of the five attempts for real failures.
CLOSED_BY_SERVER = 3


def _closed_by_server(exception: Exception) -> bool:
    return isinstance(exception, httpx.RemoteProtocolError) and "ConnectionTerminated" in str(exception)


_backoff = wait_exponential(multiplier=1, min=1, max=60)


def _wait(retry_state) -> float:
    """Honour Graph's Retry-After on throttling; otherwise back off exponentially."""
    exc = retry_state.outcome.exception() if retry_state.outcome else None
    hinted = getattr(exc, "retry_after", None)
    if hinted:
        return min(float(hinted), 120.0)
    return _backoff(retry_state)


def api_retry_decorator():
    """Up to 5 attempts for retryable Graph failures (see `_is_retryable_exception`)."""
    return retry(
        retry=retry_if_exception(_is_retryable_exception),
        stop=stop_after_attempt(5),
        wait=_wait,
        before_sleep=before_sleep_log(logger, logging.WARNING),
        reraise=True,
    )


def _retry_after(response: httpx.Response) -> Optional[float]:
    value = response.headers.get("Retry-After")
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        parsed = email.utils.parsedate_to_datetime(value)
        return max(0.0, parsed.timestamp() - time.time()) if parsed else None


class GraphHttp:
    """Shared httpx client with a cached, proactively refreshed bearer token."""

    REFRESH_MARGIN = 300  # seconds before expiry

    def __init__(self, credential, base_url: str = GRAPH_BASE_URL, transport=None):
        self.credential = credential
        self.base_url = base_url.rstrip("/")
        self._token: Optional[str] = None
        self._expires_on = 0.0
        self._token_lock = asyncio.Lock()
        self._client = httpx.AsyncClient(
            http2=transport is None,
            timeout=httpx.Timeout(120.0, connect=30.0),
            limits=httpx.Limits(max_connections=50, max_keepalive_connections=50),
            transport=transport,
        )

    def url(self, path_or_url: str) -> str:
        return path_or_url if path_or_url.startswith("https://") else self.base_url + path_or_url

    async def _bearer(self) -> str:
        if self._token and time.time() < self._expires_on - self.REFRESH_MARGIN:
            return self._token
        async with self._token_lock:
            if not self._token or time.time() >= self._expires_on - self.REFRESH_MARGIN:
                # azure-identity is synchronous and may hit the network.
                token = await asyncio.to_thread(self.credential.get_token, GRAPH_SCOPE)
                self._token, self._expires_on = token.token, float(token.expires_on)
        return self._token

    @api_retry_decorator()
    async def request(self, method: str, path_or_url: str, json: Any = None,
                      headers: Optional[Dict[str, str]] = None) -> Any:
        sent = {"Authorization": "Bearer " + await self._bearer(), **(headers or {})}
        response = await self._send(method, path_or_url, json, sent)
        if response.status_code == 401 and self._token:
            # Token revoked or clock skew: force one refresh before failing.
            self._expires_on = 0.0
            sent["Authorization"] = "Bearer " + await self._bearer()
            response = await self._send(method, path_or_url, json, sent)
        if response.status_code >= 400:
            code, message = "", response.text[:300]
            try:
                error = response.json().get("error") or {}
                code, message = error.get("code", ""), error.get("message", message)
            except ValueError:
                pass
            raise GraphError(response.status_code, code, message, _retry_after(response))
        return response.json() if response.content else None

    async def _send(self, method: str, path_or_url: str, json: Any, headers: Dict[str, str]) -> httpx.Response:
        for attempt in range(CLOSED_BY_SERVER + 1):
            try:
                return await self._client.request(method, self.url(path_or_url), json=json, headers=headers)
            except httpx.RemoteProtocolError as error:
                if not _closed_by_server(error) or attempt == CLOSED_BY_SERVER:
                    raise
                logger.debug("Graph closed the connection; sending the request again")

    async def get(self, path_or_url: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return await self.request("GET", path_or_url, headers=headers)

    async def post(self, path_or_url: str, json: Any) -> Any:
        return await self.request("POST", path_or_url, json=json)

    async def pages(
        self,
        path_or_url: str,
        headers: Optional[Dict[str, str]] = None,
        prefetch: bool = False,
    ) -> AsyncIterator[List[Dict]]:
        """Yield each page's `value` list, following `@odata.nextLink` to the end.

        An incomplete page or a repeated continuation link raises, so a partial
        read is never mistaken for a complete collection. With `prefetch`, the
        next page is requested before the current one is handed to the caller,
        so Graph latency overlaps the caller's processing (the caller must
        yield to the loop, e.g. by offloading blocking writes to a thread).
        """
        visited = {path_or_url}
        pending = asyncio.ensure_future(self.get(path_or_url, headers=headers))
        try:
            while pending is not None:
                page = await pending
                pending = None
                if not isinstance(page, dict) or not isinstance(page.get("value"), list):
                    raise RuntimeError("Microsoft Graph returned an incomplete collection")
                url = page.get("@odata.nextLink")
                if url:
                    if url in visited:
                        raise RuntimeError("Graph pagination repeated a continuation URL")
                    visited.add(url)
                    if prefetch:
                        pending = asyncio.ensure_future(self.get(url, headers=headers))
                yield page["value"]
                if url and not prefetch:
                    pending = asyncio.ensure_future(self.get(url, headers=headers))
        finally:
            if pending is not None:  # caller stopped early: drop the prefetched page quietly
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)

    async def aclose(self) -> None:
        await self._client.aclose()


_SPECIAL = {
    "odata_type": "@odata.type",
    "odata_next_link": "@odata.nextLink",
    "odata_delta_link": "@odata.deltaLink",
    "additional_data": None,
}


def _camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(part[:1].upper() + part[1:] for part in rest)


class GraphObject:
    """Read-only snake_case view of a Graph JSON object (SDK-style attribute access)."""

    __slots__ = ("_data",)

    def __init__(self, data: Dict[str, Any]):
        object.__setattr__(self, "_data", data)

    @staticmethod
    def wrap(value: Any) -> Any:
        if isinstance(value, dict):
            return GraphObject(value)
        if isinstance(value, list):
            return [GraphObject.wrap(v) for v in value]
        return value

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__"):
            raise AttributeError(name)
        if name in _SPECIAL:
            key = _SPECIAL[name]
            return self._data if key is None else self._data.get(key)
        data = self._data
        key = _camel(name)
        if key not in data:
            # Graph spells a few properties with upper-case runs (e.g. "oauth2PermissionScopes").
            key = next((k for k in data if re.sub(r"[^a-z0-9]", "", k.lower()) == name.replace("_", "").lower()), key)
        return GraphObject.wrap(data.get(key))

    def __setattr__(self, name, value):
        raise AttributeError("GraphObject is read-only")

    def __repr__(self) -> str:
        return f"GraphObject({self._data!r})"

    def to_dict(self) -> Dict[str, Any]:
        return self._data
