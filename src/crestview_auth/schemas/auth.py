from typing import ClassVar

from pydantic import BaseModel, Field, field_validator


class LoginRequest(BaseModel):
    allowed_client_types: ClassVar[set[str]] = {"operator", "admin", "wall", "service"}

    username: str = Field(min_length=1, max_length=191)
    password: str = Field(min_length=1)
    device_id: str | None = None
    client_type: str | None = None
    tenant_id: str | None = None

    @field_validator("client_type")
    @classmethod
    def validate_client_type(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if not normalized:
            return None
        if normalized not in cls.allowed_client_types:
            allowed = ", ".join(sorted(cls.allowed_client_types))
            raise ValueError(f"client_type must be one of: {allowed}")
        return normalized


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=1)
    device_id: str | None = None


class LogoutRequest(BaseModel):
    refresh_token: str | None = None
    logout_all_sessions: bool = False


class UserClaims(BaseModel):
    user_id: str
    display_name: str
    roles: list[str]
    permissions: list[str]


class TokenResponse(BaseModel):
    access_token: str
    expires_in: int
    refresh_token: str
    refresh_expires_in: int
    token_type: str = "Bearer"
    user: UserClaims


class MeResponse(BaseModel):
    user_id: str
    username: str
    display_name: str
    roles: list[str]
    permissions: list[str]
    org_unit: str | None = None
    tenant_id: str | None = None


class IntrospectRequest(BaseModel):
    token: str
    token_type_hint: str = "access_token"


class IntrospectResponse(BaseModel):
    active: bool
    sub: str | None = None
    username: str | None = None
    roles: list[str] = []
    permissions: list[str] = []
    exp: int | None = None
    iat: int | None = None
