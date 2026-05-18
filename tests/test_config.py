from crestview_auth.core.config import Settings, get_settings


def test_settings_defaults_without_env_file():
    settings = Settings(_env_file=None)

    assert settings.auth_db_url == "sqlite:///./crestview_auth_dev.db"
    assert settings.issuer == "crestview-auth"
    assert settings.audience == "crestview-api"
    assert settings.access_token_ttl_seconds == 900
    assert settings.default_tenant_id == "00000000-0000-0000-0000-000000000000"


def test_settings_reads_environment_overrides(monkeypatch):
    monkeypatch.setenv("AUTH_DB_URL", "mysql+pymysql://user:pass@localhost:3306/test")
    monkeypatch.setenv("ACCESS_TOKEN_TTL_SECONDS", "60")
    monkeypatch.setenv("DEFAULT_TENANT_ID", "tenant-1")

    settings = Settings(_env_file=None)

    assert settings.auth_db_url == "mysql+pymysql://user:pass@localhost:3306/test"
    assert settings.access_token_ttl_seconds == 60
    assert settings.default_tenant_id == "tenant-1"


def test_get_settings_caches_instance(monkeypatch):
    get_settings.cache_clear()
    monkeypatch.setenv("ISSUER", "first-issuer")

    first = get_settings()
    monkeypatch.setenv("ISSUER", "second-issuer")
    second = get_settings()

    assert first is second
    assert second.issuer == "first-issuer"

    get_settings.cache_clear()


def test_get_settings_cache_can_be_cleared(monkeypatch):
    get_settings.cache_clear()
    monkeypatch.setenv("ISSUER", "first-issuer")
    assert get_settings().issuer == "first-issuer"

    get_settings.cache_clear()
    monkeypatch.setenv("ISSUER", "second-issuer")
    assert get_settings().issuer == "second-issuer"

    get_settings.cache_clear()
