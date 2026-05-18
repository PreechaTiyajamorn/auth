from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from crestview_auth.core.errors import ApiError
from crestview_auth.core.security import create_access_token
from crestview_auth.db.session import Base, get_db
from crestview_auth.main import create_app
from crestview_auth.models.iam import User
from crestview_auth.schemas.auth import LoginRequest


def test_app_registers_routes():
    app = create_app()
    paths = {route.path for route in app.routes}
    assert "/auth/login" in paths
    assert "/auth/refresh" in paths
    assert "/auth/me" in paths
    assert "/.well-known/jwks.json" in paths
    assert "/iam/users/{user_id}" in paths
    assert "/get/users/{user_id}" in paths


def test_health_endpoint_returns_ok():
    client = TestClient(create_app())

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_legacy_get_user_route_returns_user():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)
    user_id = str(uuid4())

    with SessionLocal() as db:
        db.add(
            User(
                user_id=user_id,
                tenant_id="tenant-1",
                username="admin",
                display_name="Admin",
                status="ACTIVE",
                failed_login_count=0,
            )
        )
        db.commit()

    def override_get_db():
        with SessionLocal() as db:
            yield db

    token, _ = create_access_token(
        subject="admin-1",
        username="admin",
        roles=["system_admin"],
        permissions=["iam.admin"],
        tenant_id="tenant-1",
        client_type="admin",
        device_id=None,
    )
    app = create_app()
    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    response = client.get(
        f"/get/users/{user_id}",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200
    assert response.json()["user_id"] == user_id


def test_get_user_route_accepts_username():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)
    user_id = str(uuid4())

    with SessionLocal() as db:
        db.add(
            User(
                user_id=user_id,
                tenant_id="00000000-0000-0000-0000-000000000000",
                username="preecha",
                display_name="Preecha",
                status="ACTIVE",
                failed_login_count=0,
            )
        )
        db.commit()

    def override_get_db():
        with SessionLocal() as db:
            yield db

    token, _ = create_access_token(
        subject="admin-1",
        username="admin",
        roles=["system_admin"],
        permissions=["iam.admin"],
        tenant_id="00000000-0000-0000-0000-000000000000",
        client_type="admin",
        device_id=None,
    )
    app = create_app()
    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    response = client.get(
        "/iam/users/preecha",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200
    assert response.json()["user_id"] == user_id


def test_correlation_id_header_is_preserved():
    client = TestClient(create_app())

    response = client.get("/health", headers={"x-correlation-id": "test-correlation-id"})

    assert response.status_code == 200
    assert response.headers["x-correlation-id"] == "test-correlation-id"


def test_api_error_response_contains_standard_envelope():
    app = create_app()

    @app.get("/test-error")
    def test_error():
        raise ApiError(418, "test_error", "Test error", {"field": "value"})

    client = TestClient(app)

    response = client.get("/test-error", headers={"x-correlation-id": "error-correlation-id"})

    assert response.status_code == 418
    assert response.headers["x-correlation-id"] == "error-correlation-id"
    assert response.json() == {
        "error": "test_error",
        "message": "Test error",
        "correlation_id": "error-correlation-id",
        "details": {"field": "value"},
    }


def test_introspect_returns_active_for_valid_access_token():
    token, _ = create_access_token(
        subject="user-1",
        username="admin",
        roles=["system_admin"],
        permissions=["iam.admin"],
        tenant_id="tenant-1",
        client_type="admin",
        device_id="device-1",
    )
    client = TestClient(create_app())

    response = client.post("/auth/introspect", json={"token": token})

    assert response.status_code == 200
    assert response.json()["active"] is True
    assert response.json()["sub"] == "user-1"
    assert response.json()["roles"] == ["system_admin"]
    assert response.json()["permissions"] == ["iam.admin"]


def test_introspect_returns_inactive_for_invalid_access_token():
    client = TestClient(create_app())

    response = client.post("/auth/introspect", json={"token": "not-a-token"})

    assert response.status_code == 200
    assert response.json()["active"] is False


def test_login_request_normalizes_client_type():
    payload = LoginRequest(username="admin", password="secret", client_type=" Admin ")
    assert payload.client_type == "admin"


def test_login_request_rejects_unknown_client_type():
    try:
        LoginRequest(username="admin", password="secret", client_type="desktop")
    except ValueError as exc:
        assert "client_type must be one of" in str(exc)
    else:
        raise AssertionError("Expected invalid client_type to fail validation")
