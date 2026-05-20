from typing import Annotated

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from crestview_auth.core.errors import ApiError
from crestview_auth.core.security import decode_access_token
from crestview_auth.db.session import get_db
from crestview_auth.services.auth_service import AuthService

bearer = HTTPBearer(auto_error=False)


def current_claims(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> dict:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise ApiError(401, "token_invalid", "Missing bearer token")
    return decode_access_token(credentials.credentials)


def optional_current_claims(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> dict | None:
    if credentials is None:
        return None
    if credentials.scheme.lower() != "bearer":
        raise ApiError(401, "token_invalid", "Missing bearer token")
    return decode_access_token(credentials.credentials)


def require_permission(permission: str):
    def dependency(
        claims: Annotated[dict, Depends(current_claims)],
        db: Annotated[Session, Depends(get_db)],
    ) -> dict:
        user, roles, permissions = AuthService(db).effective_authorization(claims["sub"])
        if permission not in permissions:
            raise ApiError(403, "forbidden", f"Missing permission: {permission}")
        claims["roles"] = roles
        claims["permissions"] = permissions
        claims["tenant_id"] = user.tenant_id
        return claims

    return dependency
