"""AWS sessions, built only from the credential assigned to the platform.

Nothing is taken from the environment, shared config files or instance metadata: a worker
may carry AWS variables that belong to something else.
"""

import os
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, Iterable, List, Optional

from botocore.config import Config
from botocore.credentials import AssumeRoleCredentialFetcher, Credentials, DeferredRefreshableCredentials
from botocore.exceptions import BotoCoreError, ClientError
from botocore.loaders import Loader
from botocore.session import Session

DENIED = {
    "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError", "AuthorizationErrorException",
}
BAD_CREDENTIAL = {
    "InvalidClientTokenId", "UnrecognizedClientException", "SignatureDoesNotMatch", "ExpiredToken", "ExpiredTokenException",
    "InvalidAccessKeyId", "AuthFailure", "IncompleteSignature",
}
SESSION_NAME = "unhiro"
CONFIG = Config(
    retries={"mode": "adaptive", "max_attempts": 8}, connect_timeout=10, read_timeout=40,
    max_pool_connections=16, ignore_configured_endpoint_urls=True, user_agent_extra="unhiro",
)
_LOADER = Loader()  # service descriptions are large; every session shares one copy
_VARS = {  # name: (config file key, environment variable, default, conversion)
    "profile": (None, None, None, None),
    "config_file": (None, None, os.devnull, None),
    "credentials_file": (None, None, os.devnull, None),
}


def code_of(error: Exception) -> str:
    if isinstance(error, ClientError):
        return error.response.get("Error", {}).get("Code", "Unknown")
    return type(error).__name__


def permission_of(error: Exception, service: str) -> str:
    operation = getattr(error, "operation_name", None)
    return f"{service}:{operation}" if operation else service


class CredentialRejected(ValueError):
    """The access key itself does not work; nothing else can be tried."""


def _session(credentials) -> Session:
    session = Session(session_vars=_VARS)
    session.register_component("data_loader", _LOADER)
    session._credentials = credentials  # set_credentials() only takes fixed keys
    return session


class Account:
    """Clients for one account. Clients are thread safe, creating them is not."""

    def __init__(self, credentials, home: str, calls: int = 8):
        self._session_of = _session(credentials)
        self._clients: Dict[Any, Any] = {}
        self._lock = threading.Lock()
        self.home = home
        self._calls = ThreadPoolExecutor(max_workers=calls, thread_name_prefix="aws-call")

    def client(self, service: str, region: Optional[str] = None):
        key = (service, region or self.home)
        with self._lock:
            if key not in self._clients:
                self._clients[key] = self._session_of.create_client(service, region_name=key[1], config=CONFIG)
            return self._clients[key]

    def map(self, function: Callable, items: Iterable) -> List[Any]:
        """Detail calls side by side, bounded for the whole account."""
        return list(self._calls.map(function, items))

    def close(self):
        self._calls.shutdown(wait=False, cancel_futures=True)
        with self._lock:
            for client in self._clients.values():
                client.close()
            self._clients.clear()


class Connection:
    """The platform's own identity, and the roles it assumes from there."""

    def __init__(self, credential: Dict[str, Any], region: Optional[str] = None):
        if credential.get("kind") != "aws_access_key":
            raise ValueError("AWS needs an AWS access key credential")
        self.home = region or "us-east-1"
        self.credentials = Credentials(
            credential["access_key_id"], credential["secret_access_key"], credential.get("session_token") or None)
        self.base = Account(self.credentials, self.home)
        self._sts = None

    def identity(self) -> Dict[str, str]:
        try:
            found = self.base.client("sts").get_caller_identity()
        except ClientError as error:
            if code_of(error) in BAD_CREDENTIAL:
                raise CredentialRejected(
                    "AWS rejected the access key. Check that the key ID and secret belong together, the key is active, "
                    "and temporary credentials include their session token and have not expired.") from None
            raise
        return {"account_id": found["Account"], "arn": found["Arn"], "partition": found["Arn"].split(":")[1]}

    def assume(self, role_arn: str, external_id: Optional[str]) -> Account:
        """Sessions are renewed by themselves, so a long read does not expire."""
        extra = {"RoleSessionName": SESSION_NAME, **({"ExternalId": external_id} if external_id else {})}
        base = _session(self.credentials)
        fetcher = AssumeRoleCredentialFetcher(
            client_creator=lambda name, **kw: base.create_client(name, **{"region_name": self.home, **kw, "config": CONFIG}),
            source_credentials=self.credentials, role_arn=role_arn, extra_args=extra)
        credentials = DeferredRefreshableCredentials(method="assume-role", refresh_using=fetcher.fetch_credentials)
        credentials.get_frozen_credentials()  # fail here, not in the middle of a read
        return Account(credentials, self.home)

    def close(self):
        self.base.close()


__all__ = ["Account", "BotoCoreError", "ClientError", "Connection", "CredentialRejected", "DENIED", "code_of", "permission_of"]
