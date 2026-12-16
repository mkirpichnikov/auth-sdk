"""authsdk 1.x: issue and verify signed service tokens."""
import base64
import hashlib
import hmac
import json
import time

__version__ = "1.0.0"
__all__ = ["AuthError", "issue_token", "verify_token", "has_scope"]


class AuthError(Exception):
    """Raised when a token is malformed, tampered with or expired."""


def _sign(secret, body):
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def issue_token(secret, sub, scopes="", tenant=None, ttl=3600, now=None):
    """Return a signed token. `scopes` is one space-separated string."""
    issued = int(time.time() if now is None else now)
    payload = {"sub": sub, "scopes": scopes, "tenant": tenant, "exp": issued + ttl}
    body = base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True).encode())
    return body.decode() + "." + _sign(secret, body)


def verify_token(secret, token, now=None):
    """Return the claims dict with keys sub, scopes, tenant, exp."""
    try:
        body, signature = token.encode().split(b".", 1)
    except (AttributeError, ValueError):
        raise AuthError("malformed token")
    if not hmac.compare_digest(_sign(secret, body), signature.decode()):
        raise AuthError("bad signature")
    try:
        payload = json.loads(base64.urlsafe_b64decode(body))
    except ValueError:
        raise AuthError("malformed token")
    current = int(time.time() if now is None else now)
    if payload["exp"] <= current:
        raise AuthError("token expired")
    return payload


def has_scope(claims, scope):
    return scope in claims["scopes"].split()
