from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from crestview_auth.core.errors import ApiError
from crestview_auth.core.security import create_access_token, utcnow
from crestview_auth.db.session import Base, get_db
from crestview_auth.main import create_app
from crestview_auth.models.iam import Permission, Role, RolePermission, User, UserRole
from crestview_auth.schemas.auth import LoginRequest


def add_authorized_user(db, *, tenant_id: str, username: str = "admin") -> tuple[str, str]:
    user_id = str(uuid4())
    user = User(
        user_id=user_id,
        tenant_id=tenant_id,
        username=username,
        display_name=username.title(),
        status="ACTIVE",
        failed_login_count=0,
    )
    role = Role(
        role_id=str(uuid4()),
        tenant_id=tenant_id,
        role_code="system_admin",
        role_name="System Admin",
        is_system_role=True,
        is_active=True,
    )
    permission = Permission(
        perm_id=str(uuid4()),
        perm_code="iam.admin",
        perm_name="IAM Admin",
        resource="iam",
        action="admin",
        is_system_permission=True,
        is_active=True,
    )
    db.add_all([user, role, permission])
    db.flush()
    db.add_all(
        [
            UserRole(user_id=user.user_id, role_id=role.role_id, assigned_at=utcnow()),
            RolePermission(role_id=role.role_id, perm_id=permission.perm_id, assigned_at=utcnow()),
        ]
    )
    db.commit()
    return user_id, username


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
        admin_id, admin_username = add_authorized_user(db, tenant_id="tenant-1")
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
        subject=admin_id,
        username=admin_username,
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
        admin_id, admin_username = add_authorized_user(db, tenant_id="00000000-0000-0000-0000-000000000000")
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
        subject=admin_id,
        username=admin_username,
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


def test_protected_iam_route_rejects_disabled_token_subject():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)

    with SessionLocal() as db:
        admin_id, admin_username = add_authorized_user(db, tenant_id="tenant-1")
        admin = db.get(User, admin_id)
        admin.status = "DISABLED"
        db.commit()

    def override_get_db():
        with SessionLocal() as db:
            yield db

    token, _ = create_access_token(
        subject=admin_id,
        username=admin_username,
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
        "/iam/users",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 403
    assert response.json()["error"] == "forbidden"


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
