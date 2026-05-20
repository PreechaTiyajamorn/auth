from datetime import timedelta
from uuid import uuid4

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from crestview_auth.core.config import Settings
from crestview_auth.core.errors import ApiError
from crestview_auth.core.security import hash_password, utcnow, verify_password
from crestview_auth.db.session import Base
from crestview_auth.models.iam import Permission, Role, RolePermission, User, UserRole
from crestview_auth.schemas.iam import RoleCreate, UserCreate
from crestview_auth.services.iam_service import IamService


def session_local():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)


def settings() -> Settings:
    return Settings(default_tenant_id="tenant-1")


def add_user(db, username: str = "admin", status: str = "ACTIVE") -> User:
    user = User(
        user_id=str(uuid4()),
        tenant_id="tenant-1",
        username=username,
        display_name="Admin",
        status=status,
        password_hash=hash_password("old-password"),
        password_algo="argon2id",
        failed_login_count=0,
    )
    db.add(user)
    db.commit()
    return user


def add_role(db, role_code: str = "admin") -> Role:
    role = Role(
        role_id=str(uuid4()),
        tenant_id="tenant-1",
        role_code=role_code,
        role_name=role_code.title(),
        is_system_role=False,
        is_active=True,
    )
    db.add(role)
    db.commit()
    return role


def add_permission(db, perm_code: str = "iam.admin") -> Permission:
    permission = Permission(
        perm_id=str(uuid4()),
        perm_code=perm_code,
        perm_name=perm_code,
        resource="iam",
        action="admin",
        is_system_permission=True,
        is_active=True,
    )
    db.add(permission)
    db.commit()
    return permission


def test_create_user_uses_default_tenant_and_hashes_password():
    SessionLocal = session_local()

    with SessionLocal() as db:
        user = IamService(db, settings()).create_user(
            UserCreate(username="operator", display_name="Operator", password="secret")
        )

    assert user.tenant_id == "tenant-1"
    assert user.password_hash != "secret"
    assert verify_password("secret", user.password_hash)
    assert user.password_algo == "argon2id"
    assert user.password_changed_at is not None


def test_create_user_rejects_duplicate_username_in_same_tenant():
    SessionLocal = session_local()

    with SessionLocal() as db:
        service = IamService(db, settings())
        service.create_user(UserCreate(username="operator", display_name="Operator"))

        try:
            service.create_user(UserCreate(username="operator", display_name="Duplicate"))
        except ApiError as exc:
            assert exc.status_code == 409
            assert exc.error == "conflict"
        else:
            raise AssertionError("Expected duplicate username to fail")


def test_soft_delete_user_hides_user_from_get_and_list():
    SessionLocal = session_local()

    with SessionLocal() as db:
        user = add_user(db)
        service = IamService(db, settings())

        service.soft_delete_user(user.user_id)
        users = service.list_users(None, None, limit=100, offset=0)

        try:
            service.get_user(user.user_id)
        except ApiError as exc:
            assert exc.status_code == 404
            assert exc.error == "not_found"
        else:
            raise AssertionError("Expected deleted user to be hidden")

    assert users == []


def test_get_user_accepts_username_in_default_tenant():
    SessionLocal = session_local()

    with SessionLocal() as db:
        user = add_user(db, username="preecha")
        found = IamService(db, settings()).get_user("preecha")

    assert found.user_id == user.user_id


def test_reset_password_unlocks_user_and_resets_failed_count():
    SessionLocal = session_local()

    with SessionLocal() as db:
        user = add_user(db, status="LOCKED")
        user.failed_login_count = 3
        user.locked_until = utcnow() + timedelta(minutes=15)
        db.commit()

        IamService(db, settings()).reset_password(user.user_id, "new-password")
        db.refresh(user)

    assert user.status == "ACTIVE"
    assert user.failed_login_count == 0
    assert user.locked_until is None
    assert verify_password("new-password", user.password_hash)


def test_replace_user_roles_replaces_existing_roles():
    SessionLocal = session_local()

    with SessionLocal() as db:
        user = add_user(db)
        old_role = add_role(db, "old")
        new_role = add_role(db, "new")
        new_role_id = new_role.role_id
        db.add(UserRole(user_id=user.user_id, role_id=old_role.role_id, assigned_at=utcnow()))
        db.commit()

        IamService(db, settings()).replace_user_roles(user.user_id, [new_role_id], assigned_by="admin-1")
        user_roles = db.scalars(select(UserRole).where(UserRole.user_id == user.user_id)).all()

    assert len(user_roles) == 1
    assert user_roles[0].role_id == new_role_id
    assert user_roles[0].assigned_by == "admin-1"


def test_replace_user_roles_reports_missing_role_ids():
    SessionLocal = session_local()

    with SessionLocal() as db:
        user = add_user(db)
        missing_role_id = str(uuid4())

        try:
            IamService(db, settings()).replace_user_roles(user.user_id, [missing_role_id], assigned_by=None)
        except ApiError as exc:
            assert exc.status_code == 404
            assert exc.error == "not_found"
            assert exc.details == {"role_ids": [missing_role_id]}
        else:
            raise AssertionError("Expected missing role to fail")


def test_replace_user_roles_rejects_role_from_other_tenant():
    SessionLocal = session_local()

    with SessionLocal() as db:
        user = add_user(db)
        other_tenant_role = Role(
            role_id=str(uuid4()),
            tenant_id="tenant-2",
            role_code="other-admin",
            role_name="Other Admin",
            is_system_role=False,
            is_active=True,
        )
        db.add(other_tenant_role)
        db.commit()

        try:
            IamService(db, settings()).replace_user_roles(
                user.user_id,
                [other_tenant_role.role_id],
                assigned_by=None,
            )
        except ApiError as exc:
            assert exc.status_code == 404
            assert exc.error == "not_found"
            assert exc.details == {"role_ids": [other_tenant_role.role_id]}
        else:
            raise AssertionError("Expected cross-tenant role assignment to fail")


def test_replace_role_permissions_replaces_existing_permissions():
    SessionLocal = session_local()

    with SessionLocal() as db:
        role = add_role(db)
        old_permission = add_permission(db, "iam.read")
        new_permission = add_permission(db, "iam.admin")
        new_permission_id = new_permission.perm_id
        db.add(RolePermission(role_id=role.role_id, perm_id=old_permission.perm_id, assigned_at=utcnow()))
        db.commit()

        IamService(db, settings()).replace_role_permissions(
            role.role_id, [new_permission_id], assigned_by="admin-1"
        )
        role_permissions = db.scalars(select(RolePermission).where(RolePermission.role_id == role.role_id)).all()

    assert len(role_permissions) == 1
    assert role_permissions[0].perm_id == new_permission_id
    assert role_permissions[0].assigned_by == "admin-1"


def test_replace_role_permissions_reports_missing_permission_ids():
    SessionLocal = session_local()

    with SessionLocal() as db:
        role = add_role(db)
        missing_perm_id = str(uuid4())

        try:
            IamService(db, settings()).replace_role_permissions(role.role_id, [missing_perm_id], assigned_by=None)
        except ApiError as exc:
            assert exc.status_code == 404
            assert exc.error == "not_found"
            assert exc.details == {"permission_ids": [missing_perm_id]}
        else:
            raise AssertionError("Expected missing permission to fail")
