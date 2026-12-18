"""One-use bearer credentials. Celery receives a random reference only."""

import hashlib
import secrets

from redis import Redis

from app.core.config import settings
from app.services.credential_service import CredentialManager


def cache():
    return Redis.from_url(settings.REDIS_URL, decode_responses=True)


def binding(platform, api):
    return hashlib.sha256(f"{platform}:{api}".encode()).hexdigest()


def submit(platform, api, token):
    ref = secrets.token_urlsafe(32)
    value = CredentialManager(None).encrypt_value(
        {"owner": binding(platform, api), "token": token}
    )
    cache().setex("azure:" + ref, 3600, value)
    return ref


def read(ref, owner, consume=False):
    redis = cache()
    key = "azure:" + ref
    value = redis.get(key)
    if value:
        data = CredentialManager(None).decrypt_value(value)
        if secrets.compare_digest(owner, data["owner"]) and (
            not consume or redis.getdel(key) == value
        ):
            return data["token"]
    raise ValueError("Submit a replacement Microsoft token")


def cancel(job):
    import json

    redis = cache()
    data = redis.get("job:" + job)
    redis.setex("cancel:" + job, 14400, "1")
    if data:
        _, ref = json.loads(data)
        if ref:
            redis.delete("azure:" + ref)
