# Changelog

## 2.0.0

Breaking changes:

- Removed the module-level functions `issue_token`, `verify_token` and `has_scope`. Use `Client.issue`, `Client.verify` and `Claims.has_scope`.
- `verify` returns a frozen `Claims` object, not a dict. Fields are `subject`, `scopes`, `tenant`, `expires_at` (v1 keys were `sub`, `scopes`, `tenant`, `exp`).
- `Claims.scopes` is a `frozenset` of strings. In v1 it was one space-separated string.
- `AuthError` is replaced by `InvalidToken`, with the subclass `ExpiredToken` for expired tokens.
- The `now=` argument is gone. Pass `clock=` to `Client` to control time in tests.
- `Client.issue` takes scopes as an iterable of strings and rejects a plain string.

Compatible:

- The token wire format still verifies in both directions for tokens issued by 1.x.

## 1.0.0

Initial release.
