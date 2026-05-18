from datetime import datetime

from pydantic import BaseModel, Field


class UserCreate(BaseModel):
    username: str = Field(min_length=1, max_length=191)
    display_name: str = Field(min_length=1, max_length=255)
    password: str | None = None
    email: str | None = None
    phone: str | None = None
    org_unit: str | None = None
    tenant_id: str | None = None
    status: str = "ACTIVE"


class UserUpdate(BaseModel):
    display_name: str | None = None
    email: str | None = None
    phone: str | None = None
    org_unit: str | None = None
    status: str | None = None


class UserOut(BaseModel):
    user_id: str
    tenant_id: str
    username: str
    display_name: str
    email: str | None = None
    phone: str | None = None
    status: str
    org_unit: str | None = None
    locked_until: datetime | None = None

    model_config = {"from_attributes": True}


class RoleCreate(BaseModel):
    role_code: str = Field(min_length=1, max_length=191)
    role_name: str = Field(min_length=1, max_length=255)
    description: str | None = None
    tenant_id: str | None = None
    is_system_role: bool = False
    is_active: bool = True


class RoleUpdate(BaseModel):
    role_name: str | None = None
    description: str | None = None
    is_active: bool | None = None


class RoleOut(BaseModel):
    role_id: str
    tenant_id: str
    role_code: str
    role_name: str
    description: str | None = None
    is_system_role: bool
    is_active: bool

    model_config = {"from_attributes": True}


class PermissionOut(BaseModel):
    perm_id: str
    perm_code: str
    perm_name: str
    resource: str
    action: str
    module: str | None = None
    is_active: bool

    model_config = {"from_attributes": True}


class ReplaceRolePermissions(BaseModel):
    permission_ids: list[str]


class ReplaceUserRoles(BaseModel):
    role_ids: list[str]


class ResetPasswordRequest(BaseModel):
    password: str = Field(min_length=1)
