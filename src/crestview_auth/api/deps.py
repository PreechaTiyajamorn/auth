from typing import Annotated

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from crestview_auth.core.errors import ApiError
from crestview_auth.core.security import decode_access_token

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
    def dependency(claims: Annotated[dict, Depends(current_claims)]) -> dict:
        if permission not in claims.get("permissions", []):
            raise ApiError(403, "forbidden", f"Missing permission: {permission}")
        return claims

    return dependency
