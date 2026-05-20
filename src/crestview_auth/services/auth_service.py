from datetime import timedelta
from uuid import uuid4

from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from crestview_auth.core.config import Settings, get_settings
from crestview_auth.core.errors import ApiError
from crestview_auth.core.security import (
    create_access_token,
    hash_password,
    hash_token,
    new_refresh_token,
    utcnow,
    verify_password,
)
from crestview_auth.models.iam import (
    AuthSession,
    LoginAttempt,
    Permission,
    RefreshToken,
    Role,
    RolePermission,
    User,
    UserRole,
)
from crestview_auth.schemas.auth import TokenResponse, UserClaims


class AuthService:
    def __init__(self, db: Session, settings: Settings | None = None) -> None:
        self.db = db
        self.settings = settings or get_settings()

    def login(
        self,
        username: str,
        password: str,
        device_id: str | None,
        client_type: str | None,
        tenant_id: str | None,
        ip_addr: str | None,
        user_agent: str | None,
    ) -> TokenResponse:
        tenant_id = tenant_id or self.settings.default_tenant_id
        user = self._find_user(tenant_id, username)

        if user is None:
            self._record_attempt(tenant_id, username, None, ip_addr, user_agent, client_type, device_id, False, "not_found")
            self.db.commit()
            raise ApiError(401, "invalid_credentials", "Invalid username or password")

        now = utcnow()
        if user.status in {"DISABLED", "DELETED"} or user.deleted_at is not None:
            self._record_attempt(tenant_id, username, user.user_id, ip_addr, user_agent, client_type, device_id, False, "disabled")
            self.db.commit()
            raise ApiError(401, "invalid_credentials", "Invalid username or password")
        if user.status == "LOCKED" or (user.locked_until and user.locked_until > now):
            self._record_attempt(tenant_id, username, user.user_id, ip_addr, user_agent, client_type, device_id, False, "locked")
            self.db.commit()
            raise ApiError(423, "account_locked", "Account is locked")
        if not verify_password(password, user.password_hash):
            user.failed_login_count += 1
            if user.failed_login_count >= self.settings.max_failed_attempts:
                user.status = "LOCKED"
                user.locked_until = now + timedelta(minutes=self.settings.lockout_minutes)
            self._record_attempt(tenant_id, username, user.user_id, ip_addr, user_agent, client_type, device_id, False, "bad_password")
            self.db.commit()
            raise ApiError(401, "invalid_credentials", "Invalid username or password")

        user.failed_login_count = 0
        user.locked_until = None
        user.status = "ACTIVE"
        user.last_login_at = now
        user.last_login_ip = ip_addr
        self._record_attempt(tenant_id, username, user.user_id, ip_addr, user_agent, client_type, device_id, True, None)
        response = self._create_session_tokens(user, device_id, client_type, ip_addr, user_agent)
        self.db.commit()
        return response

    def refresh(self, refresh_token: str, device_id: str | None, ip_addr: str | None) -> TokenResponse:
        token_hash = hash_token(refresh_token)
        token = self.db.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
        now = utcnow()

        if token is None:
            raise ApiError(401, "invalid_refresh_token", "Refresh token is invalid")

        session = self.db.get(AuthSession, token.session_id)
        if token.revoked_at is not None:
            self._revoke_family(token.token_family_id, "reuse_detected")
            if session:
                session.status = "REUSED_TOKEN_DETECTED"
                session.revoked_at = now
                session.revoke_reason = "refresh_token_reuse_detected"
            self.db.commit()
            raise ApiError(409, "refresh_token_reuse_detected", "Refresh token reuse detected")
        if token.expires_at <= now or session is None or session.status != "ACTIVE" or session.expires_at <= now:
            raise ApiError(401, "invalid_refresh_token", "Refresh token is expired or inactive")

        user = self.db.get(User, token.user_id)
        if user is None or user.status != "ACTIVE" or user.deleted_at is not None:
            raise ApiError(401, "invalid_refresh_token", "User is inactive")

        raw_new_refresh = new_refresh_token()
        new_token = RefreshToken(
            token_id=str(uuid4()),
            session_id=token.session_id,
            user_id=token.user_id,
            token_hash=hash_token(raw_new_refresh),
            token_family_id=token.token_family_id,
            parent_token_id=token.token_id,
            issued_at=now,
            expires_at=now + timedelta(seconds=self.settings.refresh_token_ttl_seconds),
            created_ip=ip_addr,
            last_ip=ip_addr,
        )
        self.db.add(new_token)
        self.db.flush()
        token.revoked_at = now
        token.revoke_reason = "rotated"
        token.replaced_by_token_id = new_token.token_id
        token.last_used_at = now
        token.last_ip = ip_addr
        session.last_seen_at = now
        if device_id:
            session.device_id = device_id
        response = self._token_response(user, raw_new_refresh, session.client_type, session.device_id)
        self.db.commit()
        return response

    def logout(self, refresh_token: str | None, logout_all_sessions: bool, user_id: str | None = None) -> None:
        now = utcnow()
        if refresh_token:
            token = self.db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(refresh_token)))
            if token is None:
                raise ApiError(400, "invalid_request", "Refresh token is invalid")
            user_id = token.user_id
            if logout_all_sessions:
                self._revoke_user_tokens(user_id, "logout_all")
            else:
                self._revoke_family(token.token_family_id, "logout")
                session = self.db.get(AuthSession, token.session_id)
                if session:
                    session.status = "LOGOUT"
                    session.revoked_at = now
                    session.revoke_reason = "logout"
        elif user_id and logout_all_sessions:
            self._revoke_user_tokens(user_id, "logout_all")
        else:
            raise ApiError(400, "invalid_request", "refresh_token or logout_all_sessions is required")
        self.db.commit()

    def effective_authorization(self, user_id: str) -> tuple[User, list[str], list[str]]:
        user = self.db.get(User, user_id)
        if user is None or user.deleted_at is not None:
            raise ApiError(401, "token_invalid", "User no longer exists")
        if user.status != "ACTIVE":
            raise ApiError(403, "forbidden", "User is not active")
        roles, permissions = self._roles_permissions(user.user_id)
        return user, roles, permissions

    def _find_user(self, tenant_id: str, username: str) -> User | None:
        return self.db.scalar(
            select(User).where(
                User.tenant_id == tenant_id,
                User.username == username,
                User.deleted_at.is_(None),
            )
        )

    def _roles_permissions(self, user_id: str) -> tuple[list[str], list[str]]:
        now = utcnow()
        role_rows = self.db.execute(
            select(Role.role_id, Role.role_code)
            .join(UserRole, UserRole.role_id == Role.role_id)
            .where(
                UserRole.user_id == user_id,
                or_(UserRole.expires_at.is_(None), UserRole.expires_at > now),
                Role.is_active.is_(True),
                Role.deleted_at.is_(None),
            )
        ).all()
        role_ids = [row.role_id for row in role_rows]
        roles = [row.role_code for row in role_rows]
        if not role_ids:
            return roles, []
        permissions = self.db.scalars(
            select(Permission.perm_code)
            .join(RolePermission, RolePermission.perm_id == Permission.perm_id)
            .where(RolePermission.role_id.in_(role_ids), Permission.is_active.is_(True))
            .distinct()
        ).all()
        return roles, list(permissions)

    def _create_session_tokens(
        self,
        user: User,
        device_id: str | None,
        client_type: str | None,
        ip_addr: str | None,
        user_agent: str | None,
    ) -> TokenResponse:
        now = utcnow()
        raw_refresh = new_refresh_token()
        session_id = str(uuid4())
        family_id = str(uuid4())
        self.db.add(
            AuthSession(
                session_id=session_id,
                user_id=user.user_id,
                device_id=device_id,
                client_type=client_type,
                ip_addr=ip_addr,
                user_agent=user_agent,
                status="ACTIVE",
                issued_at=now,
                last_seen_at=now,
                expires_at=now + timedelta(seconds=self.settings.session_absolute_ttl_seconds),
            )
        )
        self.db.add(
            RefreshToken(
                token_id=str(uuid4()),
                session_id=session_id,
                user_id=user.user_id,
                token_hash=hash_token(raw_refresh),
                token_family_id=family_id,
                issued_at=now,
                expires_at=now + timedelta(seconds=self.settings.refresh_token_ttl_seconds),
                created_ip=ip_addr,
                last_ip=ip_addr,
            )
        )
        return self._token_response(user, raw_refresh, client_type, device_id)

    def _token_response(
        self,
        user: User,
        raw_refresh: str,
        client_type: str | None,
        device_id: str | None,
    ) -> TokenResponse:
        roles, permissions = self._roles_permissions(user.user_id)
        access_token, expires_in = create_access_token(
            user.user_id,
            user.username,
            roles,
            permissions,
            user.tenant_id,
            client_type,
            device_id,
            self.settings,
        )
        return TokenResponse(
            access_token=access_token,
            expires_in=expires_in,
            refresh_token=raw_refresh,
            refresh_expires_in=self.settings.refresh_token_ttl_seconds,
            user=UserClaims(
                user_id=user.user_id,
                display_name=user.display_name,
                roles=roles,
                permissions=permissions,
            ),
        )

    def _record_attempt(
        self,
        tenant_id: str,
        username: str,
        user_id: str | None,
        ip_addr: str | None,
        user_agent: str | None,
        client_type: str | None,
        device_id: str | None,
        success: bool,
        failure_reason: str | None,
    ) -> None:
        self.db.add(
            LoginAttempt(
                attempt_id=str(uuid4()),
                tenant_id=tenant_id,
                username=username,
                user_id=user_id,
                ip_addr=ip_addr,
                user_agent=user_agent,
                client_type=client_type,
                device_id=device_id,
                success=success,
                failure_reason=failure_reason,
                attempted_at=utcnow(),
            )
        )

    def _revoke_family(self, family_id: str, reason: str) -> None:
        self.db.execute(
            update(RefreshToken)
            .where(RefreshToken.token_family_id == family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=utcnow(), revoke_reason=reason)
        )

    def _revoke_user_tokens(self, user_id: str, reason: str) -> None:
        now = utcnow()
        self.db.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now, revoke_reason=reason)
        )
        self.db.execute(
            update(AuthSession)
            .where(AuthSession.user_id == user_id, AuthSession.status == "ACTIVE")
            .values(status="REVOKED", revoked_at=now, revoke_reason=reason)
        )


def bootstrap_user_password(user: User, password: str) -> None:
    user.password_hash = hash_password(password)
    user.password_algo = "argon2id"
    user.password_changed_at = utcnow()
