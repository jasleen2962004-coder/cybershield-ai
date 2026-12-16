"""Inbound (per-client-IP) rate limiting for the new module endpoints.

Built on services.ratelimit.allow (in-process sliding window). The client IP is
taken from the socket peer address; X-Forwarded-For is deliberately NOT trusted
(it is client-controlled). Behind a reverse proxy, run uvicorn with
--proxy-headers and --forwarded-allow-ips so request.client is the real client.
"""
from fastapi import HTTPException, Request

from services import ratelimit


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def check(request: Request, name: str, max_calls: int, per_seconds: float = 60.0) -> None:
    """Raise HTTP 429 when this client exceeded `max_calls` per `per_seconds` for bucket `name`."""
    if not ratelimit.allow(f"in:{name}:{client_ip(request)}", max_calls, per_seconds):
        raise HTTPException(status_code=429, detail="Too many requests - please wait a moment and try again.")
