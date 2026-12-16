# Migrating from 1.x to 2.0

| 1.x | 2.0 |
| --- | --- |
| `issue_token(secret, sub, scopes="a b", tenant=t, ttl=n, now=ts)` | `Client(secret, clock=...).issue(sub, scopes=["a", "b"], tenant=t, ttl=n)` |
| `verify_token(secret, token, now=ts)` | `Client(secret, clock=...).verify(token)` |
| `has_scope(claims, "a")` | `claims.has_scope("a")` |
| `claims["sub"]` | `claims.subject` |
| `claims["scopes"]` (string) | `claims.scopes` (frozenset) |
| `claims["tenant"]` | `claims.tenant` |
| `claims["exp"]` | `claims.expires_at` |
| `except AuthError` | `except InvalidToken` |

There is no compatibility shim in 2.0. Code that passes the v1 claims dict to other modules, stores it, or hashes it needs either a small adapter at the boundary that rebuilds the v1 shape, or a change to the code that consumes it.
