import pytest

from authsdk import AuthError, has_scope, issue_token, verify_token


def test_round_trip():
    token = issue_token("s", "svc-a", scopes="a:read a:write", tenant="acme", ttl=60, now=1000)
    claims = verify_token("s", token, now=1001)
    assert claims == {"sub": "svc-a", "scopes": "a:read a:write", "tenant": "acme", "exp": 1060}
    assert has_scope(claims, "a:read")
    assert not has_scope(claims, "a:admin")


def test_rejects_bad_signature():
    token = issue_token("s", "svc-a")
    with pytest.raises(AuthError):
        verify_token("other", token)


def test_rejects_expired():
    token = issue_token("s", "svc-a", ttl=10, now=1000)
    with pytest.raises(AuthError):
        verify_token("s", token, now=1010)


def test_rejects_malformed():
    with pytest.raises(AuthError):
        verify_token("s", "not-a-token")
