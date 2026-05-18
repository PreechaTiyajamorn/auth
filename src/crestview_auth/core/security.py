from datetime import UTC, datetime, timedelta
from hashlib import sha256
from secrets import token_urlsafe
from uuid import uuid4

import jwt
from functools import lru_cache

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import PyJWTError
from passlib.context import CryptContext

from crestview_auth.core.config import Settings, get_settings
from crestview_auth.core.errors import ApiError


password_context = CryptContext(schemes=["argon2", "bcrypt"], deprecated="auto")


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def hash_password(password: str) -> str:
    return password_context.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    if not password_hash:
        return False
    return password_context.verify(password, password_hash)


def new_refresh_token() -> str:
    return token_urlsafe(48)


def hash_token(token: str) -> str:
    return sha256(token.encode("utf-8")).hexdigest()


@lru_cache
def _dev_private_key() -> str:
    # Development-only fallback. Production must provide stable PEM keys.
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def private_key(settings: Settings | None = None) -> str:
    settings = settings or get_settings()
    return settings.jwt_private_key_pem or _dev_private_key()


def public_key(settings: Settings | None = None) -> str:
    settings = settings or get_settings()
    if settings.jwt_public_key_pem:
        return settings.jwt_public_key_pem
    key = serialization.load_pem_private_key(private_key(settings).encode(), password=None)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()


def create_access_token(
    subject: str,
    username: str,
    roles: list[str],
    permissions: list[str],
    tenant_id: str,
    client_type: str | None,
    device_id: str | None,
    settings: Settings | None = None,
) -> tuple[str, int]:
    settings = settings or get_settings()
    now = utcnow()
    expires_at = now + timedelta(seconds=settings.access_token_ttl_seconds)
    payload = {
        "iss": settings.issuer,
        "sub": subject,
        "aud": settings.audience,
        "exp": expires_at,
        "iat": now,
        "nbf": now,
        "jti": str(uuid4()),
        "username": username,
        "roles": roles,
        "permissions": permissions,
        "tenant_id": tenant_id,
        "client_type": client_type,
        "device_id": device_id,
    }
    token = jwt.encode(
        payload,
        private_key(settings),
        algorithm=settings.jwt_algorithm,
        headers={"kid": settings.jwks_kid_active},
    )
    return token, settings.access_token_ttl_seconds


def decode_access_token(token: str, settings: Settings | None = None) -> dict:
    settings = settings or get_settings()
    try:
        return jwt.decode(
            token,
            public_key(settings),
            algorithms=[settings.jwt_algorithm],
            issuer=settings.issuer,
            audience=settings.audience,
        )
    except PyJWTError as exc:
        raise ApiError(401, "token_invalid", "Access token is invalid or expired") from exc


def jwks(settings: Settings | None = None) -> dict:
    settings = settings or get_settings()
    key = serialization.load_pem_public_key(public_key(settings).encode())
    numbers = key.public_numbers()
    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "kid": settings.jwks_kid_active,
                "alg": settings.jwt_algorithm,
                "n": jwt.utils.base64url_encode(
                    numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
                ).decode(),
                "e": jwt.utils.base64url_encode(
                    numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
                ).decode(),
            }
        ]
    }
