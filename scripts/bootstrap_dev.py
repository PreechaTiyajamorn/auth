import os
from uuid import uuid4

from sqlalchemy import select

from crestview_auth.core.security import hash_password, utcnow
from crestview_auth.db.session import Base, SessionLocal, engine
from crestview_auth.models.iam import Permission, Role, RolePermission, User, UserRole


DEFAULT_TENANT_ID = "00000000-0000-0000-0000-000000000000"

PERMISSIONS = [
    ("iam.admin", "IAM Administration", "iam", "manage", "admin"),
    ("iam.read", "IAM Read", "iam", "read", "admin"),
    ("camera.read", "Camera Read", "camera", "read", "vms"),
    ("camera.control", "Camera Control", "camera", "control", "vms"),
    ("incident.read", "Incident Read", "incident", "read", "incident"),
    ("incident.manage", "Incident Manage", "incident", "manage", "incident"),
]


def main() -> None:
    Base.metadata.create_all(bind=engine)
    password = os.getenv("INITIAL_ADMIN_PASSWORD")
    with SessionLocal() as db:
        permission_by_code = {}
        for code, name, resource, action, module in PERMISSIONS:
            permission = db.scalar(select(Permission).where(Permission.perm_code == code))
            if permission is None:
                permission = Permission(
                    perm_id=str(uuid4()),
                    perm_code=code,
                    perm_name=name,
                    resource=resource,
                    action=action,
                    module=module,
                    is_system_permission=True,
                    is_active=True,
                )
                db.add(permission)
            permission_by_code[code] = permission
        role = db.scalar(
            select(Role).where(Role.tenant_id == DEFAULT_TENANT_ID, Role.role_code == "system_admin")
        )
        if role is None:
            role = Role(
                role_id=str(uuid4()),
                tenant_id=DEFAULT_TENANT_ID,
                role_code="system_admin",
                role_name="System Administrator",
                description="Built-in administrator role",
                is_system_role=True,
                is_active=True,
            )
            db.add(role)
            db.flush()

        db.flush()
        for permission in permission_by_code.values():
            exists = db.scalar(
                select(RolePermission).where(
                    RolePermission.role_id == role.role_id,
                    RolePermission.perm_id == permission.perm_id,
                )
            )
            if exists is None:
                db.add(
                    RolePermission(
                        role_id=role.role_id,
                        perm_id=permission.perm_id,
                        assigned_at=utcnow(),
                    )
                )

        if password:
            admin = db.scalar(
                select(User).where(User.tenant_id == DEFAULT_TENANT_ID, User.username == "admin")
            )
            if admin is None:
                admin = User(
                    user_id=str(uuid4()),
                    tenant_id=DEFAULT_TENANT_ID,
                    username="admin",
                    display_name="System Administrator",
                    status="ACTIVE",
                    password_hash=hash_password(password),
                    password_algo="argon2id",
                    password_changed_at=utcnow(),
                    mfa_enabled=False,
                    failed_login_count=0,
                )
                db.add(admin)
                db.flush()
                db.add(UserRole(user_id=admin.user_id, role_id=role.role_id, assigned_at=utcnow()))

        db.commit()


if __name__ == "__main__":
    main()
