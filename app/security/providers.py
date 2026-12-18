"""Provider methods run in the API thread pool, including discovery and token exchange."""

from typing import Protocol

from fastapi import Request, Response


class IdentityProvider(Protocol):
    def begin_login(self) -> Response: ...
    def complete_login(self, request: Request) -> Response: ...
    def refresh_identity(self, user: dict, key: str) -> None: ...
    def validate_access_token(self, token: str) -> dict: ...
    def logout(self, key: str) -> None: ...


def entra() -> IdentityProvider:
    from . import oidc

    return oidc
