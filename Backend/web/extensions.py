"""Shared Flask extensions (attached to the app in web_setup.py)."""
from flask import g, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address


def rate_limit_key() -> str:
    """Key rate limits by authenticated user_id when available, else left-most client IP behind reverse proxies."""
    user = getattr(g, "user", None)
    if user and user.get("id"):
        return f"user:{user['id']}"
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        first_ip = xff.split(",")[0].strip()
        if first_ip:
            return f"ip:{first_ip}"
    return f"ip:{get_remote_address()}"


limiter = Limiter(key_func=rate_limit_key)
