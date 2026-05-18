from crestview_auth.core.config import Settings
from crestview_auth.core.errors import ApiError
from crestview_auth.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    hash_token,
    jwks,
    verify_password,
)


def token_settings(**overrides) -> Settings:
    values = {
        "issuer": "issuer-a",
        "audience": "audience-a",
        "access_token_ttl_seconds": 900,
    }
    values.update(overrides)
    return Settings(**values)


def test_password_hashing_roundtrip():
    hashed = hash_password("secret")
    assert hashed != "secret"
    assert verify_password("secret", hashed)
    assert not verify_password("wrong", hashed)
    assert not verify_password("secret", None)


def test_token_hash_is_deterministic_and_not_raw():
    raw = "refresh-token"
    assert hash_token(raw) == hash_token(raw)
    assert hash_token(raw) != raw


def test_jwt_roundtrip_and_jwks():
    settings = token_settings()
    token, expires_in = create_access_token(
        subject="user-1",
        username="admin",
        roles=["system_admin"],
        permissions=["iam.admin"],
        tenant_id="tenant-1",
        client_type="admin",
        device_id="device-1",
        settings=settings,
    )
    claims = decode_access_token(token, settings)
    keys = jwks(settings)["keys"]
    assert expires_in > 0
    assert claims["sub"] == "user-1"
    assert claims["tenant_id"] == "tenant-1"
    assert claims["roles"] == ["system_admin"]
    assert claims["permissions"] == ["iam.admin"]
    assert keys[0]["kty"] == "RSA"
    assert keys[0]["kid"] == settings.jwks_kid_active


def test_decode_rejects_wrong_issuer():
    token, _ = create_access_token(
        subject="user-1",
        username="admin",
        roles=[],
        permissions=[],
        tenant_id="tenant-1",
        client_type=None,
        device_id=None,
        settings=token_settings(issuer="issuer-a"),
    )

    try:
        decode_access_token(token, token_settings(issuer="issuer-b"))
    except ApiError as exc:
        assert exc.status_code == 401
        assert exc.error == "token_invalid"
    else:
        raise AssertionError("Expected wrong issuer to fail")


def test_decode_rejects_wrong_audience():
    token, _ = create_access_token(
        subject="user-1",
        username="admin",
        roles=[],
        permissions=[],
        tenant_id="tenant-1",
        client_type=None,
        device_id=None,
        settings=token_settings(audience="audience-a"),
    )

    try:
        decode_access_token(token, token_settings(audience="audience-b"))
    except ApiError as exc:
        assert exc.status_code == 401
        assert exc.error == "token_invalid"
    else:
        raise AssertionError("Expected wrong audience to fail")


def test_decode_rejects_expired_token():
    settings = token_settings(access_token_ttl_seconds=-1)
    token, _ = create_access_token(
        subject="user-1",
        username="admin",
        roles=[],
        permissions=[],
        tenant_id="tenant-1",
        client_type=None,
        device_id=None,
        settings=settings,
    )

    try:
        decode_access_token(token, settings)
    except ApiError as exc:
        assert exc.status_code == 401
        assert exc.error == "token_invalid"
    else:
        raise AssertionError("Expected expired token to fail")
