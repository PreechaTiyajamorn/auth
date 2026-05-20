from datetime import timedelta
from uuid import uuid4

from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import sessionmaker

from crestview_auth.core.config import Settings
from crestview_auth.core.errors import ApiError
from crestview_auth.core.security import hash_password, hash_token, utcnow
from crestview_auth.db.session import Base
from crestview_auth.models.iam import AuthSession, LoginAttempt, Permission, RefreshToken, Role, RolePermission, User, UserRole
from crestview_auth.services.auth_service import AuthService


def session_local():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)


def settings() -> Settings:
    return Settings(default_tenant_id="tenant-1", max_failed_attempts=2, lockout_minutes=15)


def add_user(db, password: str = "secret", status: str = "ACTIVE") -> User:
    user = User(
        user_id=str(uuid4()),
        tenant_id="tenant-1",
        username="admin",
        display_name="Admin",
        status=status,
        password_hash=hash_password(password),
        password_algo="argon2id",
        failed_login_count=0,
    )
    db.add(user)
    db.commit()
    return user


def add_session_and_refresh_token(
    db,
    user: User,
    raw_refresh: str = "refresh-token",
    *,
    revoked: bool = False,
    expired: bool = False,
) -> tuple[AuthSession, RefreshToken]:
    now = utcnow()
    session = AuthSession(
        session_id=str(uuid4()),
        user_id=user.user_id,
        device_id="device-1",
        client_type="admin",
        status="ACTIVE",
        issued_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(days=30),
    )
    token = RefreshToken(
        token_id=str(uuid4()),
        session_id=session.session_id,
        user_id=user.user_id,
        token_hash=hash_token(raw_refresh),
        token_family_id=str(uuid4()),
        issued_at=now,
        expires_at=now - timedelta(minutes=1) if expired else now + timedelta(days=30),
        revoked_at=now if revoked else None,
        revoke_reason="rotated" if revoked else None,
    )
    db.add_all([session, token])
    db.commit()
    return session, token


def test_refresh_inserts_replacement_before_updating_rotated_token():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)

    statements: list[str] = []
    event.listen(engine, "before_cursor_execute", lambda *args: statements.append(args[2]))

    now = utcnow()
    user_id = str(uuid4())
    session_id = str(uuid4())
    old_token_id = str(uuid4())
    raw_refresh = "old-refresh-token"

    with SessionLocal() as db:
        db.add(
            User(
                user_id=user_id,
                tenant_id="tenant-1",
                username="admin",
                display_name="Admin",
                status="ACTIVE",
            )
        )
        db.add(
            AuthSession(
                session_id=session_id,
                user_id=user_id,
                device_id="device-1",
                client_type="admin",
                status="ACTIVE",
                issued_at=now,
                last_seen_at=now,
                expires_at=now + timedelta(days=30),
            )
        )
        db.add(
            RefreshToken(
                token_id=old_token_id,
                session_id=session_id,
                user_id=user_id,
                token_hash=hash_token(raw_refresh),
                token_family_id=str(uuid4()),
                issued_at=now,
                expires_at=now + timedelta(days=30),
            )
        )
        db.commit()
        statements.clear()

        response = AuthService(db, Settings(default_tenant_id="tenant-1")).refresh(
            raw_refresh,
            device_id="device-2",
            ip_addr="127.0.0.1",
        )

        old_token = db.get(RefreshToken, old_token_id)
        new_token = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(response.refresh_token)))

    refresh_token_writes = [
        statement.strip().upper()
        for statement in statements
        if "IAM_REFRESH_TOKENS" in statement.upper()
        and (statement.strip().upper().startswith("INSERT") or statement.strip().upper().startswith("UPDATE"))
    ]

    assert old_token is not None
    assert new_token is not None
    assert old_token.replaced_by_token_id == new_token.token_id
    assert new_token.parent_token_id == old_token_id
    assert refresh_token_writes[0].startswith("INSERT INTO IAM_REFRESH_TOKENS")
    assert any(statement.startswith("UPDATE IAM_REFRESH_TOKENS") for statement in refresh_token_writes)


def test_login_success_creates_session_refresh_token_and_attempt():
    SessionLocal = session_local()

    with SessionLocal() as db:
        user = add_user(db)

        response = AuthService(db, settings()).login(
            username="admin",
            password="secret",
            device_id="device-1",
            client_type="admin",
            tenant_id=None,
            ip_addr="127.0.0.1",
            user_agent="pytest",
        )

        db.refresh(user)
        sessions = db.scalars(select(AuthSession).where(AuthSession.user_id == user.user_id)).all()
        refresh_tokens = db.scalars(select(RefreshToken).where(RefreshToken.user_id == user.user_id)).all()
        attempts = db.scalars(select(LoginAttempt).where(LoginAttempt.user_id == user.user_id)).all()

    assert response.user.user_id == user.user_id
    assert response.refresh_token
    assert user.failed_login_count == 0
    assert user.last_login_ip == "127.0.0.1"
    assert len(sessions) == 1
    assert sessions[0].device_id == "device-1"
    assert len(refresh_tokens) == 1
    assert refresh_tokens[0].token_hash == hash_token(response.refresh_token)
    assert len(attempts) == 1
    assert attempts[0].success is True


def test_bad_password_locks_user_after_max_failed_attempts():
    SessionLocal = session_local()

    with SessionLocal() as db:
        user = add_user(db)
        service = AuthService(db, settings())

        for _ in range(2):
            try:
                service.login("admin", "wrong", None, "admin", None, "127.0.0.1", "pytest")
            except ApiError as exc:
                assert exc.error == "invalid_credentials"
            else:
                raise AssertionError("Expected bad password to fail")

        db.refresh(user)
        attempts = db.scalars(select(LoginAttempt).where(LoginAttempt.user_id == user.user_id)).all()

    assert user.failed_login_count == 2
    assert user.status == "LOCKED"
    assert user.locked_until is not None
    assert [attempt.failure_reason for attempt in attempts] == ["bad_password", "bad_password"]


def test_refresh_reuse_revokes_family_and_marks_session():
    SessionLocal = session_local()

    with SessionLocal() as db:
        user = add_user(db)
        session, token = add_session_and_refresh_token(db, user, revoked=True)
        active_family_token = RefreshToken(
            token_id=str(uuid4()),
            session_id=session.session_id,
            user_id=user.user_id,
            token_hash=hash_token("family-token"),
            token_family_id=token.token_family_id,
            issued_at=utcnow(),
            expires_at=utcnow() + timedelta(days=30),
        )
        db.add(active_family_token)
        db.commit()

        try:
            AuthService(db, settings()).refresh("refresh-token", device_id=None, ip_addr="127.0.0.1")
        except ApiError as exc:
            assert exc.status_code == 409
            assert exc.error == "refresh_token_reuse_detected"
        else:
            raise AssertionError("Expected refresh token reuse to fail")

        db.refresh(session)
        db.refresh(active_family_token)

    assert session.status == "REUSED_TOKEN_DETECTED"
    assert session.revoke_reason == "refresh_token_reuse_detected"
    assert active_family_token.revoked_at is not None
    assert active_family_token.revoke_reason == "reuse_detected"


def test_refresh_rejects_expired_token():
    SessionLocal = session_local()

    with SessionLocal() as db:
        user = add_user(db)
        add_session_and_refresh_token(db, user, expired=True)

        try:
            AuthService(db, settings()).refresh("refresh-token", device_id=None, ip_addr=None)
        except ApiError as exc:
            assert exc.status_code == 401
            assert exc.error == "invalid_refresh_token"
        else:
            raise AssertionError("Expected expired refresh token to fail")


def test_logout_revokes_current_token_family():
    SessionLocal = session_local()

    with SessionLocal() as db:
        user = add_user(db)
        session, token = add_session_and_refresh_token(db, user)

        AuthService(db, settings()).logout("refresh-token", logout_all_sessions=False)

        db.refresh(session)
        db.refresh(token)

    assert session.status == "LOGOUT"
    assert session.revoke_reason == "logout"
    assert token.revoked_at is not None
    assert token.revoke_reason == "logout"


def test_logout_all_sessions_revokes_user_sessions_and_tokens():
    SessionLocal = session_local()

    with SessionLocal() as db:
        user = add_user(db)
        first_session, first_token = add_session_and_refresh_token(db, user, "refresh-1")
        second_session, second_token = add_session_and_refresh_token(db, user, "refresh-2")

        AuthService(db, settings()).logout(None, logout_all_sessions=True, user_id=user.user_id)

        db.refresh(first_session)
        db.refresh(second_session)
        db.refresh(first_token)
        db.refresh(second_token)

    assert first_session.status == "REVOKED"
    assert second_session.status == "REVOKED"
    assert first_token.revoke_reason == "logout_all"
    assert second_token.revoke_reason == "logout_all"


def test_effective_authorization_rejects_disabled_user():
    SessionLocal = session_local()

    with SessionLocal() as db:
        user = add_user(db, status="DISABLED")

        try:
            AuthService(db, settings()).effective_authorization(user.user_id)
        except ApiError as exc:
            assert exc.status_code == 403
            assert exc.error == "forbidden"
        else:
            raise AssertionError("Expected disabled user authorization to fail")


def test_effective_authorization_ignores_expired_user_roles():
    SessionLocal = session_local()

    with SessionLocal() as db:
        user = add_user(db)
        active_role = Role(
            role_id=str(uuid4()),
            tenant_id="tenant-1",
            role_code="active",
            role_name="Active",
            is_system_role=False,
            is_active=True,
        )
        expired_role = Role(
            role_id=str(uuid4()),
            tenant_id="tenant-1",
            role_code="expired",
            role_name="Expired",
            is_system_role=False,
            is_active=True,
        )
        active_permission = Permission(
            perm_id=str(uuid4()),
            perm_code="active.read",
            perm_name="Active Read",
            resource="active",
            action="read",
            is_system_permission=True,
            is_active=True,
        )
        expired_permission = Permission(
            perm_id=str(uuid4()),
            perm_code="expired.read",
            perm_name="Expired Read",
            resource="expired",
            action="read",
            is_system_permission=True,
            is_active=True,
        )
        db.add_all([active_role, expired_role, active_permission, expired_permission])
        db.flush()
        db.add_all(
            [
                UserRole(user_id=user.user_id, role_id=active_role.role_id, assigned_at=utcnow()),
                UserRole(
                    user_id=user.user_id,
                    role_id=expired_role.role_id,
                    assigned_at=utcnow(),
                    expires_at=utcnow() - timedelta(minutes=1),
                ),
                RolePermission(role_id=active_role.role_id, perm_id=active_permission.perm_id, assigned_at=utcnow()),
                RolePermission(role_id=expired_role.role_id, perm_id=expired_permission.perm_id, assigned_at=utcnow()),
            ]
        )
        db.commit()

        _, roles, permissions = AuthService(db, settings()).effective_authorization(user.user_id)

    assert roles == ["active"]
    assert permissions == ["active.read"]
