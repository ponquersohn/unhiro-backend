"""Read-only Cyera API client.

Cyera allows 10 calls per minute on the identity list and 100 rows per page.
Errors carry the status only: response bodies can hold personal data.
"""

import logging
import threading
import time
from collections import deque
from typing import Any, Callable, Dict, Optional

import httpx

logger = logging.getLogger(__name__)

HOSTS = {"us": "https://api.cyera.io", "eu": "https://api-eu.cyera.io"}
IDENTITIES = "/v1/identities"
PAGE = 100
ATTEMPTS = 5


class CyeraError(Exception):
    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


class Pace:
    """At most `calls` starts in any `seconds` window, shared by all threads."""

    def __init__(self, calls: int, seconds: float, clock=time.monotonic, sleep=time.sleep):
        self.calls, self.seconds, self.clock, self.sleep = calls, seconds, clock, sleep
        self._starts: deque = deque()
        self._lock = threading.Lock()

    def wait(self) -> None:
        while True:
            with self._lock:
                now = self.clock()
                while self._starts and now - self._starts[0] >= self.seconds:
                    self._starts.popleft()
                if len(self._starts) < self.calls:
                    self._starts.append(now)
                    return
                delay = self.seconds - (now - self._starts[0])
            self.sleep(max(delay, 0.01))


class Cyera:
    REFRESH_MARGIN = 300  # seconds before the token expires

    def __init__(
        self,
        client_id: str,
        secret: str,
        region: str = "us",
        transport: Optional[httpx.BaseTransport] = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        attempts: int = ATTEMPTS,
    ):
        self._attempts = attempts
        self._login = {"clientId": client_id, "secret": secret}
        self._sleep, self._clock = sleep, clock
        self._token: Optional[str] = None
        self._expires = 0.0
        self._token_lock = threading.Lock()
        # A second more than Cyera's window, so clock differences never cause a 429.
        self._pace = Pace(10, 61, clock, sleep)
        self._http = httpx.Client(
            base_url=HOSTS[region], timeout=httpx.Timeout(120.0, connect=30.0), transport=transport
        )

    def close(self) -> None:
        self._http.close()

    def _bearer(self, rejected: Optional[str] = None) -> str:
        with self._token_lock:
            if self._token is None or self._token == rejected or self._clock() >= self._expires - self.REFRESH_MARGIN:
                data = self._send("POST", "/v1/login", json=self._login)
                self._token = data["jwt"]
                self._expires = self._clock() + float(data.get("expiresIn") or 3600)
            return self._token

    def get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        token = self._bearer()
        try:
            return self._send("GET", path, params=params, token=token)
        except CyeraError as error:
            if error.status != 401:
                raise
            return self._send("GET", path, params=params, token=self._bearer(rejected=token))

    def _send(self, method: str, path: str, token: Optional[str] = None, **kwargs) -> Dict[str, Any]:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        for attempt in range(1, self._attempts + 1):
            if path == IDENTITIES:
                self._pace.wait()
            wait = min(2.0**attempt, 60.0)
            try:
                response = self._http.request(method, path, headers=headers, **kwargs)
            except httpx.TransportError as error:
                status, problem = None, type(error).__name__
            else:
                status, problem = response.status_code, f"HTTP {response.status_code}"
                if response.is_success:
                    return response.json()
                if status == 429:
                    hint = response.headers.get("Retry-After") or response.headers.get("X-RateLimit-Reset")
                    wait = min(float(hint), 300.0) if hint and hint.replace(".", "", 1).isdigit() else 60.0
                elif status < 500:
                    if path == "/v1/login":
                        raise CyeraError("Cyera rejected the client ID or secret", status)
                    raise CyeraError(f"Cyera {path.split('?')[0]}: {problem}", status)
            if attempt == self._attempts:
                raise CyeraError(f"Cyera {path}: {problem} after {self._attempts} attempts", status)
            logger.warning("Cyera %s: %s, retrying in %.0fs", path, problem, wait)
            self._sleep(wait)
        raise AssertionError("unreachable")
