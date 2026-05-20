from uuid import uuid4

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from crestview_auth.core.config import Settings, get_settings
from crestview_auth.core.errors import ApiError
from crestview_auth.core.security import hash_password, utcnow
from crestview_auth.models.iam import Permission, Role, RolePermission, User, UserRole
from crestview_auth.schemas.iam import RoleCreate, RoleUpdate, UserCreate, UserUpdate


class IamService:
    def __init__(self, db: Session, settings: Settings | None = None) -> None:
        self.db = db
        self.settings = settings or get_settings()

    def list_users(self, tenant_id: str | None, search: str | None, limit: int, offset: int) -> list[User]:
        tenant_id = tenant_id or self.settings.default_tenant_id
        stmt = select(User).where(User.tenant_id == tenant_id, User.deleted_at.is_(None))
        if search:
            stmt = stmt.where(User.username.contains(search))
        return list(self.db.scalars(stmt.order_by(User.username).limit(limit).offset(offset)))

    def create_user(self, payload: UserCreate) -> User:
        tenant_id = payload.tenant_id or self.settings.default_tenant_id
        if self._username_exists(tenant_id, payload.username):
            raise ApiError(409, "conflict", "Username already exists")
        user = User(
            user_id=str(uuid4()),
            tenant_id=tenant_id,
            username=payload.username,
            display_name=payload.display_name,
            email=payload.email,
            phone=payload.phone,
            org_unit=payload.org_unit,
            status=payload.status,
            password_hash=hash_password(payload.password) if payload.password else None,
            password_algo="argon2id" if payload.password else None,
            password_changed_at=utcnow() if payload.password else None,
            mfa_enabled=False,
            failed_login_count=0,
        )
        self.db.add(user)
        self.db.commit()
        self.db.refresh(user)
        return user

    def get_user(self, user_id: str) -> User:
        user = self.db.get(User, user_id)
        if user is not None and user.deleted_at is None:
            return user

        tenant_id = self.settings.default_tenant_id
        user = self.db.scalar(
            select(User).where(
                User.tenant_id == tenant_id,
                User.username == user_id,
                User.deleted_at.is_(None),
            )
        )
        if user is None:
            raise ApiError(404, "not_found", "User not found")
        return user

    def update_user(self, user_id: str, payload: UserUpdate) -> User:
        user = self.get_user(user_id)
        for field, value in payload.model_dump(exclude_unset=True).items():
            setattr(user, field, value)
        self.db.commit()
        self.db.refresh(user)
        return user

    def soft_delete_user(self, user_id: str) -> None:
        user = self.get_user(user_id)
        user.status = "DELETED"
        user.deleted_at = utcnow()
        self.db.commit()

    def reset_password(self, user_id: str, password: str) -> None:
        user = self.get_user(user_id)
        user.password_hash = hash_password(password)
        user.password_algo = "argon2id"
        user.password_changed_at = utcnow()
        user.failed_login_count = 0
        user.locked_until = None
        if user.status == "LOCKED":
            user.status = "ACTIVE"
        self.db.commit()

    def list_roles(self, tenant_id: str | None) -> list[Role]:
        tenant_id = tenant_id or self.settings.default_tenant_id
        return list(
            self.db.scalars(
                select(Role).where(Role.tenant_id == tenant_id, Role.deleted_at.is_(None)).order_by(Role.role_code)
            )
        )

    def create_role(self, payload: RoleCreate) -> Role:
        tenant_id = payload.tenant_id or self.settings.default_tenant_id
        role = Role(
            role_id=str(uuid4()),
            tenant_id=tenant_id,
            role_code=payload.role_code,
            role_name=payload.role_name,
            description=payload.description,
            is_system_role=payload.is_system_role,
            is_active=payload.is_active,
        )
        self.db.add(role)
        self.db.commit()
        self.db.refresh(role)
        return role

    def get_role(self, role_id: str) -> Role:
        role = self.db.get(Role, role_id)
        if role is None or role.deleted_at is not None:
            raise ApiError(404, "not_found", "Role not found")
        return role

    def update_role(self, role_id: str, payload: RoleUpdate) -> Role:
        role = self.get_role(role_id)
        for field, value in payload.model_dump(exclude_unset=True).items():
            setattr(role, field, value)
        self.db.commit()
        self.db.refresh(role)
        return role

    def soft_delete_role(self, role_id: str) -> None:
        role = self.get_role(role_id)
        role.deleted_at = utcnow()
        role.is_active = False
        self.db.commit()

    def list_permissions(self) -> list[Permission]:
        return list(self.db.scalars(select(Permission).order_by(Permission.perm_code)))

    def replace_role_permissions(self, role_id: str, permission_ids: list[str], assigned_by: str | None) -> None:
        self.get_role(role_id)
        found = set(self.db.scalars(select(Permission.perm_id).where(Permission.perm_id.in_(permission_ids))))
        missing = sorted(set(permission_ids) - found)
        if missing:
            raise ApiError(404, "not_found", "Some permissions were not found", {"permission_ids": missing})
        self.db.execute(delete(RolePermission).where(RolePermission.role_id == role_id))
        now = utcnow()
        for perm_id in permission_ids:
            self.db.add(RolePermission(role_id=role_id, perm_id=perm_id, assigned_by=assigned_by, assigned_at=now))
        self.db.commit()

    def replace_user_roles(self, user_id: str, role_ids: list[str], assigned_by: str | None) -> None:
        user = self.get_user(user_id)
        found = set(
            self.db.scalars(
                select(Role.role_id).where(
                    Role.role_id.in_(role_ids),
                    Role.tenant_id == user.tenant_id,
                    Role.deleted_at.is_(None),
                )
            )
        )
        missing = sorted(set(role_ids) - found)
        if missing:
            raise ApiError(404, "not_found", "Some roles were not found", {"role_ids": missing})
        self.db.execute(delete(UserRole).where(UserRole.user_id == user_id))
        now = utcnow()
        for role_id in role_ids:
            self.db.add(UserRole(user_id=user_id, role_id=role_id, assigned_by=assigned_by, assigned_at=now))
        self.db.commit()

    def _username_exists(self, tenant_id: str, username: str) -> bool:
        return (
            self.db.scalar(
                select(User.user_id).where(
                    User.tenant_id == tenant_id,
                    User.username == username,
                    User.deleted_at.is_(None),
                )
            )
            is not None
        )
