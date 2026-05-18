from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    auth_db_url: str = Field(
        default="sqlite:///./crestview_auth_dev.db",
        description="SQLAlchemy database URL. Use MySQL in shared environments.",
    )
    issuer: str = "crestview-auth"
    audience: str = "crestview-api"
    jwt_algorithm: str = "RS256"
    jwks_kid_active: str = "dev-key"
    jwt_private_key_pem: str | None = None
    jwt_public_key_pem: str | None = None
    access_token_ttl_seconds: int = 900
    refresh_token_ttl_seconds: int = 2_592_000
    session_absolute_ttl_seconds: int = 2_592_000
    max_failed_attempts: int = 5
    lockout_minutes: int = 15
    default_tenant_id: str = "00000000-0000-0000-0000-000000000000"


@lru_cache
def get_settings() -> Settings:
    return Settings()

