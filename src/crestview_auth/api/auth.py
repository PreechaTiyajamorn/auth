from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from crestview_auth.api.deps import current_claims, optional_current_claims
from crestview_auth.core.errors import ApiError
from crestview_auth.core.security import decode_access_token, jwks
from crestview_auth.db.session import get_db
from crestview_auth.schemas.auth import (
    IntrospectRequest,
    IntrospectResponse,
    LoginRequest,
    LogoutRequest,
    MeResponse,
    RefreshRequest,
    TokenResponse,
)
from crestview_auth.services.auth_service import AuthService

router = APIRouter(tags=["auth"])


@router.post("/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Annotated[Session, Depends(get_db)]) -> TokenResponse:
    return AuthService(db).login(
        payload.username,
        payload.password,
        payload.device_id,
        payload.client_type,
        payload.tenant_id,
        request.client.host if request.client else None,
        request.headers.get("user-agent"),
    )


@router.post("/auth/refresh", response_model=TokenResponse)
def refresh(payload: RefreshRequest, request: Request, db: Annotated[Session, Depends(get_db)]) -> TokenResponse:
    return AuthService(db).refresh(
        payload.refresh_token,
        payload.device_id,
        request.client.host if request.client else None,
    )


@router.post("/auth/logout", status_code=204)
def logout(
    payload: LogoutRequest,
    db: Annotated[Session, Depends(get_db)],
    claims: Annotated[dict | None, Depends(optional_current_claims)] = None,
) -> Response:
    AuthService(db).logout(
        payload.refresh_token,
        payload.logout_all_sessions,
        claims.get("sub") if claims else None,
    )
    return Response(status_code=204)


@router.get("/auth/me", response_model=MeResponse)
def me(claims: Annotated[dict, Depends(current_claims)], db: Annotated[Session, Depends(get_db)]) -> MeResponse:
    user, roles, permissions = AuthService(db).effective_authorization(claims["sub"])
    return MeResponse(
        user_id=user.user_id,
        username=user.username,
        display_name=user.display_name,
        roles=roles,
        permissions=permissions,
        org_unit=user.org_unit,
        tenant_id=user.tenant_id,
    )


@router.get("/.well-known/jwks.json")
def get_jwks() -> dict:
    return jwks()


@router.post("/auth/introspect", response_model=IntrospectResponse)
def introspect(payload: IntrospectRequest) -> IntrospectResponse:
    try:
        claims = decode_access_token(payload.token)
    except ApiError:
        return IntrospectResponse(active=False)
    return IntrospectResponse(
        active=True,
        sub=claims.get("sub"),
        username=claims.get("username"),
        roles=claims.get("roles", []),
        permissions=claims.get("permissions", []),
        exp=claims.get("exp"),
        iat=claims.get("iat"),
    )
