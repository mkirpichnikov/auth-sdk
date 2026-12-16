"""authsdk 2.x: issue and verify signed service tokens."""
import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import FrozenSet, Optional

__version__ = "2.0.0"
__all__ = ["Claims", "Client", "ExpiredToken", "InvalidToken"]


class InvalidToken(Exception):
    """Raised when a token is malformed or tampered with."""


class ExpiredToken(InvalidToken):
    """Raised when a token is past its expiry."""


@dataclass(frozen=True)
class Claims:
    subject: str
    scopes: FrozenSet[str]
    tenant: Optional[str]
    expires_at: int

    def has_scope(self, scope):
        return scope in self.scopes


class Client:
    def __init__(self, secret, clock=time.time):
        self._secret = secret.encode()
        self._clock = clock

    def _sign(self, body):
        return hmac.new(self._secret, body, hashlib.sha256).hexdigest()

    def issue(self, subject, scopes=(), tenant=None, ttl=3600):
        if isinstance(scopes, str):
            raise TypeError("scopes must be an iterable of strings, not one string")
        payload = {
            "sub": subject,
            "scopes": sorted(scopes),
            "tenant": tenant,
            "exp": int(self._clock()) + ttl,
        }
        body = base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True).encode())
        return body.decode() + "." + self._sign(body)

    def verify(self, token):
        try:
            body, signature = token.encode().split(b".", 1)
        except (AttributeError, ValueError):
            raise InvalidToken("malformed token")
        if not hmac.compare_digest(self._sign(body), signature.decode()):
            raise InvalidToken("bad signature")
        try:
            payload = json.loads(base64.urlsafe_b64decode(body))
        except ValueError:
            raise InvalidToken("malformed token")
        if payload["exp"] <= int(self._clock()):
            raise ExpiredToken("token expired")
        raw = payload["scopes"]
        # Tokens issued by 1.x carry scopes as one space-separated string.
        scopes = raw.split() if isinstance(raw, str) else raw
        return Claims(
            subject=payload["sub"],
            scopes=frozenset(scopes),
            tenant=payload.get("tenant"),
            expires_at=payload["exp"],
        )
