"""Fixed-window rate limiting in Redis. Fails closed: if Redis is unavailable, protected
endpoints return 503 rather than silently dropping brute-force protection.

Key namespace: ``emprit:rl:*`` (not tenant data). Tenant-scoped Redis keys introduced by later
phases must use ``emprit:t:{tenant_id}:*`` - see docs/tenant-isolation.md."""
from __future__ import annotations

import redis
from fastapi import HTTPException

from .config import get_settings

_client: redis.Redis | None = None


def client() -> redis.Redis:
    global _client
    if _client is None:
        _client = redis.Redis.from_url(
            get_settings().redis_url, socket_timeout=2, socket_connect_timeout=2, decode_responses=True
        )
    return _client


def hit(key: str, window_seconds: int) -> tuple[int, int]:
    full = f"emprit:rl:{key}"
    try:
        pipe = client().pipeline()
        pipe.incr(full)
        pipe.expire(full, window_seconds, nx=True)
        pipe.ttl(full)
        count, _, ttl = pipe.execute()
    except redis.RedisError as exc:
        raise HTTPException(503, detail="Rate limiter unavailable; try again shortly.") from exc
    return int(count), max(int(ttl), 1)


def enforce(key: str, limit: int, window_seconds: int) -> None:
    count, ttl = hit(key, window_seconds)
    if count > limit:
        raise HTTPException(
            429, detail="Too many requests. Please wait before retrying.", headers={"Retry-After": str(ttl)}
        )


def reset(key: str) -> None:
    try:
        client().delete(f"emprit:rl:{key}")
    except redis.RedisError:
        pass
