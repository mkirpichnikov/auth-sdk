import pytest

from authsdk import Claims, Client, ExpiredToken, InvalidToken


def test_round_trip():
    client = Client("s", clock=lambda: 1000)
    token = client.issue("svc-a", scopes=["a:read", "a:write"], tenant="acme", ttl=60)
    claims = client.verify(token)
    assert claims == Claims("svc-a", frozenset({"a:read", "a:write"}), "acme", 1060)
    assert claims.has_scope("a:read")
    assert not claims.has_scope("a:admin")


def test_rejects_string_scopes():
    with pytest.raises(TypeError):
        Client("s").issue("svc-a", scopes="a:read a:write")


def test_rejects_bad_signature():
    token = Client("s").issue("svc-a")
    with pytest.raises(InvalidToken):
        Client("other").verify(token)


def test_rejects_expired():
    token = Client("s", clock=lambda: 1000).issue("svc-a", ttl=10)
    with pytest.raises(ExpiredToken):
        Client("s", clock=lambda: 1010).verify(token)


def test_reads_v1_wire_format():
    # Issued by authsdk 1.0.0 with secret "s", sub "svc-a", scopes "a:read a:write", exp 1060.
    import base64, hashlib, hmac, json
    payload = {"sub": "svc-a", "scopes": "a:read a:write", "tenant": None, "exp": 1060}
    body = base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True).encode())
    token = body.decode() + "." + hmac.new(b"s", body, hashlib.sha256).hexdigest()
    claims = Client("s", clock=lambda: 1000).verify(token)
    assert claims.scopes == frozenset({"a:read", "a:write"})
