from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from crestview_auth.api.deps import require_permission
from crestview_auth.db.session import get_db
from crestview_auth.schemas.iam import (
    PermissionOut,
    ReplaceRolePermissions,
    ReplaceUserRoles,
    ResetPasswordRequest,
    RoleCreate,
    RoleOut,
    RoleUpdate,
    UserCreate,
    UserOut,
    UserUpdate,
)
from crestview_auth.services.iam_service import IamService

router = APIRouter(prefix="/iam", tags=["iam"])
legacy_get_router = APIRouter(prefix="/get", tags=["iam"], include_in_schema=False)
AdminClaims = Annotated[dict, Depends(require_permission("iam.admin"))]


@router.get("/users", response_model=list[UserOut])
def list_users(
    db: Annotated[Session, Depends(get_db)],
    _: AdminClaims,
    tenant_id: str | None = None,
    search: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list:
    return IamService(db).list_users(tenant_id, search, limit, offset)


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(payload: UserCreate, db: Annotated[Session, Depends(get_db)], _: AdminClaims):
    return IamService(db).create_user(payload)


@router.get("/users/{user_id}", response_model=UserOut)
def get_user(user_id: str, db: Annotated[Session, Depends(get_db)], _: AdminClaims):
    return IamService(db).get_user(user_id)


@legacy_get_router.get("/users/{user_id}", response_model=UserOut)
def get_user_legacy(user_id: str, db: Annotated[Session, Depends(get_db)], _: AdminClaims):
    return IamService(db).get_user(user_id)


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(user_id: str, payload: UserUpdate, db: Annotated[Session, Depends(get_db)], _: AdminClaims):
    return IamService(db).update_user(user_id, payload)


@router.post("/users/{user_id}/disable", status_code=204)
def disable_user(user_id: str, db: Annotated[Session, Depends(get_db)], _: AdminClaims):
    IamService(db).update_user(user_id, UserUpdate(status="DISABLED"))
    return Response(status_code=204)


@router.post("/users/{user_id}/enable", status_code=204)
def enable_user(user_id: str, db: Annotated[Session, Depends(get_db)], _: AdminClaims):
    IamService(db).update_user(user_id, UserUpdate(status="ACTIVE"))
    return Response(status_code=204)


@router.post("/users/{user_id}/reset-password", status_code=204)
def reset_password(
    user_id: str,
    payload: ResetPasswordRequest,
    db: Annotated[Session, Depends(get_db)],
    _: AdminClaims,
):
    IamService(db).reset_password(user_id, payload.password)
    return Response(status_code=204)


@router.delete("/users/{user_id}", status_code=204)
def delete_user(user_id: str, db: Annotated[Session, Depends(get_db)], _: AdminClaims):
    IamService(db).soft_delete_user(user_id)
    return Response(status_code=204)


@router.get("/roles", response_model=list[RoleOut])
def list_roles(db: Annotated[Session, Depends(get_db)], _: AdminClaims, tenant_id: str | None = None):
    return IamService(db).list_roles(tenant_id)


@router.post("/roles", response_model=RoleOut, status_code=201)
def create_role(payload: RoleCreate, db: Annotated[Session, Depends(get_db)], _: AdminClaims):
    return IamService(db).create_role(payload)


@router.get("/roles/{role_id}", response_model=RoleOut)
def get_role(role_id: str, db: Annotated[Session, Depends(get_db)], _: AdminClaims):
    return IamService(db).get_role(role_id)


@router.patch("/roles/{role_id}", response_model=RoleOut)
def update_role(role_id: str, payload: RoleUpdate, db: Annotated[Session, Depends(get_db)], _: AdminClaims):
    return IamService(db).update_role(role_id, payload)


@router.delete("/roles/{role_id}", status_code=204)
def delete_role(role_id: str, db: Annotated[Session, Depends(get_db)], _: AdminClaims):
    IamService(db).soft_delete_role(role_id)
    return Response(status_code=204)


@router.get("/permissions", response_model=list[PermissionOut])
def list_permissions(db: Annotated[Session, Depends(get_db)], _: AdminClaims):
    return IamService(db).list_permissions()


@router.put("/roles/{role_id}/permissions", status_code=204)
def replace_role_permissions(
    role_id: str,
    payload: ReplaceRolePermissions,
    db: Annotated[Session, Depends(get_db)],
    claims: AdminClaims,
):
    IamService(db).replace_role_permissions(role_id, payload.permission_ids, claims.get("sub"))
    return Response(status_code=204)


@router.put("/users/{user_id}/roles", status_code=204)
def replace_user_roles(
    user_id: str,
    payload: ReplaceUserRoles,
    db: Annotated[Session, Depends(get_db)],
    claims: AdminClaims,
):
    IamService(db).replace_user_roles(user_id, payload.role_ids, claims.get("sub"))
    return Response(status_code=204)
