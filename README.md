# auth-sdk

A small Python library for issuing and verifying signed service tokens.

```
pip install "authsdk @ git+https://github.com/mkirpichnikov/auth-sdk@v1.0.0"
```

## Versions

| Tag | Status | Notes |
| --- | --- | --- |
| `v1.0.0` | Maintenance ends soon | Module-level functions, claims as a dict |
| `v2.0.0` | Current | `Client` class, typed `Claims`, new exceptions |

Version 2 is a breaking release. See [MIGRATION.md](MIGRATION.md) and [CHANGELOG.md](CHANGELOG.md).

## Development

```
pip install -e . pytest
pytest -q
```
