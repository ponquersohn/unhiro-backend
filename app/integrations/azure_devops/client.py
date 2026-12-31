"""Read-only REST transport. Never follow links or include response bodies in errors."""

import time
from urllib.parse import quote

import httpx

SCOPE = "499b84ac-1321-427f-aa17-267ca6975798/.default"
PREVIEW = "7.1-preview.1"


class Incomplete(Exception):
    pass


def segment(value):
    if not value or str(value).strip() in (".", ".."):
        raise Incomplete("Invalid identifier")
    return quote(str(value), safe="")


def client(config):
    if config["kind"] == "token":
        if not config.get("token") or config.get("token_type") == "Anthropic API key":
            raise ValueError("Select an Azure DevOps PAT")
        return httpx.Client(auth=("", config["token"]), timeout=30)
    from app.services.microsoft import provider

    credential = provider(config)

    def authorize(request):
        request.headers["Authorization"] = "Bearer " + credential.get_token(SCOPE).token
        return request

    return httpx.Client(auth=authorize, timeout=30)


class Reader:
    def __init__(self, http, organization):
        self.http = http
        self.organization = segment(organization)

    def get(self, path, *, project=None, graph=False, version=None, **params):
        host = "vssps.dev.azure.com" if graph else "dev.azure.com"
        prefix = self.organization + ("/" + segment(project) if project else "")
        url = f"https://{host}/{prefix}/_apis/{path}"
        params["api-version"] = version or (PREVIEW if graph else "7.1")
        for attempt in range(5):
            try:
                response = self.http.get(url, params=params, follow_redirects=False)
            except httpx.TransportError:
                if attempt == 4:
                    raise Incomplete("Network timeout") from None
                time.sleep(2**attempt)
                continue
            status = response.status_code
            try:
                delay = max(0, float(response.headers.get("retry-after", "0")))
            except ValueError:
                delay = 0
            if status in (429, 500, 502, 503, 504) and attempt < 4 and delay <= 120:
                time.sleep(delay or 2**attempt)
                continue
            if status != 200:
                raise Incomplete(f"HTTP {status}")
            if delay > 120:
                raise Incomplete("Throttled")
            if delay:
                time.sleep(delay)
            try:
                data = response.json()
            except ValueError:
                raise Incomplete("Invalid response") from None
            if not isinstance(data, dict):
                raise Incomplete("Invalid response")
            return data, response.headers.get("x-ms-continuationtoken") or data.get(
                "continuationToken"
            )

    def one(self, path, **params):
        data, token = self.get(path, **params)
        if token:
            raise Incomplete("Unexpected pagination")
        return data

    def rows(self, path, **params):
        seen = set()
        while True:
            data, token = self.get(path, **params)
            items = data.get("value")
            if not isinstance(items, list) or not all(
                isinstance(item, dict) for item in items
            ):
                raise Incomplete("Invalid page")
            yield from items
            if not token:
                return
            if str(token) in seen:
                raise Incomplete("Repeated continuation token")
            seen.add(str(token))
            params["continuationToken"] = token
