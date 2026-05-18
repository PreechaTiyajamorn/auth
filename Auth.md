# Auth & Identity Service — Program Specification

## 1. Overview

### 1.1 Purpose
The **Auth & Identity Service** provides centralized authentication and authorization for all CrestView backend services and clients. It is responsible for **login/logout**, **JWT issuance and lifecycle**, **RBAC (roles/permissions)**, and **session management** as identified in *Backend API Layer (1.2)*. 

### 1.2 Scope
In scope:
- User authentication (credential verification) and token issuance (Access/Refresh).
- Token validation support (JWKS publication, optional token introspection).
- Role-Based Access Control (RBAC): roles, permissions, and assignments.
- Session lifecycle: refresh token storage, revocation, logout, rotation policies.
- Audit/security event emission for authentication and authorization actions.

Out of scope (handled by other components unless explicitly integrated later):
- UI/administration screens (Admin Web).
- Domain authorization logic inside individual services (they enforce RBAC decisions using the claims/introspection results).
- Notification delivery, reporting, incident management, VMS operations.

### 1.3 Consumers
- **API Gateway / BFF**: login, refresh, token validation and/or key retrieval.
- **Backend services** (VMS, GIS, Incident & Workflow, etc.): permission checks using JWT claims or Auth introspection endpoint.
- **Admin & System Config Service**: optional user/role synchronization workflows.

---

## 2. Responsibilities

### 2.1 Authentication
- Verify credentials (username/password; optional pluggable IdP in future).
- Issue **Access JWT** with claims required by downstream services.
- Issue **Refresh Token** (opaque) and manage rotation/revocation.
- Support logout and global session invalidation (per user, per device, or per token family).

### 2.2 Authorization (RBAC)
- Maintain RBAC objects:
  - Users
  - Roles
  - Permissions (fine-grained actions)
  - Assignments (user↔role, role↔permission)
- Provide authorization data via:
  - JWT embedded claims (roles/scopes)
  - Introspection endpoint for authoritative/real-time checks (optional)

### 2.3 Session Management
- Track refresh tokens and active sessions.
- Detect suspicious activity (e.g., refresh token reuse).
- Enforce policies (max sessions, idle timeout, absolute lifetime).

### 2.4 Security & Audit
- Record authentication events (login success/failure, refresh, logout, password change, role changes).
- Publish security-relevant events to Log & Audit Store and optionally to Message Bus.

---

## 3. Context, Dependencies, and Data Stores

### 3.1 Upstream / Downstream Interfaces
- **API Gateway → Auth**: login, refresh, logout, (optional) introspection.
- **Other Services → Auth**: permission checks (shared RBAC library or introspection).
- **Admin & System Config → Auth**: user/role sync (if separated).

### 3.2 Data Stores
- **IdentityDB (Relational DB)**: users, roles, permissions, assignments, refresh token metadata, password hashes.
- **Session Cache (Redis, optional)**: token blacklists, JWKS cache, rate-limit counters, login attempt throttling.
- **Log & Audit Store**: append-only audit trails and security logs.

### 3.3 External Dependencies (Optional/Future)
- External IdP (OIDC/SAML) for enterprise SSO.
- MFA provider (TOTP/SMS/email) if required later.

---

## 4. Public API (REST)

> **Note:** The canonical entrypoint for clients is the **API Gateway**. These endpoints are exposed behind the Gateway and must not be called directly by untrusted networks.

### 4.1 Authentication Endpoints

#### POST `/auth/login`
Authenticate and issue tokens.

Request (JSON)
```json
{
  "username": "string",
  "password": "string",
  "device_id": "string (optional)",
  "client_type": "operator|admin|wall|service (optional)"
}
```

Response (200)
```json
{
  "access_token": "jwt",
  "expires_in": 900,
  "refresh_token": "opaque",
  "refresh_expires_in": 2592000,
  "token_type": "Bearer",
  "user": {
    "user_id": "uuid",
    "display_name": "string",
    "roles": ["string"],
    "permissions": ["string"]
  }
}
```

Errors
- 400 invalid_request
- 401 invalid_credentials
- 423 account_locked
- 429 too_many_attempts

#### POST `/auth/refresh`
Rotate refresh token and issue new access token.

Request
```json
{
  "refresh_token": "opaque",
  "device_id": "string (optional)"
}
```

Response (200): same shape as `/auth/login` with new tokens.

Errors
- 401 invalid_refresh_token
- 401 refresh_token_revoked
- 409 refresh_token_reuse_detected

#### POST `/auth/logout`
Invalidate the current session (refresh token family) and optionally blacklist the presented access token until expiry.

Request
```json
{
  "refresh_token": "opaque (recommended)",
  "logout_all_sessions": false
}
```

Response (204 No Content)

Errors
- 400 invalid_request

#### GET `/auth/me`
Return identity and effective authorization for the currently authenticated principal.

Headers
- `Authorization: Bearer <access_token>`

Response (200)
```json
{
  "user_id": "uuid",
  "username": "string",
  "display_name": "string",
  "roles": ["string"],
  "permissions": ["string"],
  "org_unit": "string (optional)",
  "tenant_id": "string (optional)"
}
```

### 4.2 Token Validation & Key Distribution

#### GET `/.well-known/jwks.json`
Return the JSON Web Key Set used to validate access tokens offline (by API Gateway and services).

Response (200): JWKS per RFC 7517.

#### POST `/auth/introspect` (optional but recommended for real-time checks)
Validate a token and return authoritative claims (and revocation state).

Request
```json
{
  "token": "jwt",
  "token_type_hint": "access_token"
}
```

Response (200)
```json
{
  "active": true,
  "sub": "uuid",
  "username": "string",
  "roles": ["string"],
  "permissions": ["string"],
  "exp": 1730000000,
  "iat": 1730000000
}
```

Errors
- 200 with `"active": false` for invalid/expired tokens
- 429 too_many_requests (protect service)

---

## 5. Admin API (REST, Restricted)

> These endpoints are intended for **Admin Web** and/or **Admin & System Config Service** via the Gateway. They must require elevated permissions (e.g., `iam.admin`).

### 5.1 Users

- `GET /iam/users` — list users (filter/sort/pagination)
- `POST /iam/users` — create user
- `GET /iam/users/{user_id}` — get user
- `PATCH /iam/users/{user_id}` — update user (status, profile)
- `POST /iam/users/{user_id}/reset-password` — force reset workflow
- `POST /iam/users/{user_id}/disable` / `.../enable`
- `DELETE /iam/users/{user_id}` — soft delete (preferred)

### 5.2 Roles & Permissions

- `GET /iam/roles`
- `POST /iam/roles`
- `GET /iam/roles/{role_id}`
- `PATCH /iam/roles/{role_id}`
- `DELETE /iam/roles/{role_id}` (soft delete)

- `GET /iam/permissions` — catalog of actions (can be static-configured)
- `PUT /iam/roles/{role_id}/permissions` — replace role permissions
- `PUT /iam/users/{user_id}/roles` — replace user roles

---

## 6. Token & Claim Model

### 6.1 Access Token (JWT)
Recommended claims:
- `iss` (issuer): `crestview-auth`
- `sub`: user UUID (or service principal UUID)
- `aud`: `crestview-api`
- `exp`, `iat`, `nbf`
- `jti`: unique token id
- `roles`: list of role names/ids
- `permissions` or `scope`: list of granted actions (optionally compressed to scopes)
- `tenant_id` (optional)
- `client_type` (optional)
- `device_id` (optional)

Signing:
- Asymmetric signing (RS256/ES256). Publish keys via JWKS.
- Key rotation supported with `kid`.

### 6.2 Refresh Token
- Opaque random value (no embedded claims).
- Stored hashed in IdentityDB (or Redis) with:
  - user_id, device_id, issued_at, expires_at
  - token_family_id (for rotation)
  - revoked_at, revoke_reason
  - last_used_at, last_ip (optional)

Rotation:
- On refresh, mint a new refresh token and revoke the old one.
- Detect reuse: if an old token is used again, revoke the entire family.

---

## 7. Core Workflows

### 7.1 Operator Login (via API Gateway)
1. Client → Gateway: `/auth/login`
2. Gateway → Auth: POST `/auth/login`
3. Auth verifies credentials, creates session, issues JWT + refresh token.
4. Gateway returns tokens to client.

### 7.2 API Call Authorization
- Preferred: Gateway validates JWT **offline** using JWKS and forwards claims to downstream services.
- Services enforce authorization using roles/permissions in JWT.
- For sensitive actions or when immediate revocation is required: service or gateway calls `/auth/introspect`.

### 7.3 Logout
- Client → Gateway: `/auth/logout`
- Gateway → Auth: POST `/auth/logout`
- Auth revokes refresh token family; optional access-token blacklist until expiry.

---

## 8. Security Controls

- Password hashing: Argon2id (preferred) or bcrypt with strong cost factor.
- Brute-force protection: per-username + per-IP throttling; temporary lockouts.
- Rate limits: enforced at Gateway and reinforced in Auth service.
- Transport: TLS everywhere; service-to-service authentication (mTLS or internal JWT).
- Least privilege: admin endpoints gated by explicit permissions.
- Secrets: stored in vault/secret manager; never in source control.
- CORS: handled at Gateway; Auth service should assume internal calls only.

---

## 9. Error Handling

### 9.1 Error Envelope
All non-2xx responses should return:
```json
{
  "error": "string_code",
  "message": "human_readable",
  "correlation_id": "string",
  "details": { "optional": "object" }
}
```

### 9.2 Standard Codes
- `invalid_request`, `invalid_credentials`, `account_locked`
- `token_expired`, `token_invalid`, `refresh_token_revoked`, `refresh_token_reuse_detected`
- `forbidden`, `not_found`, `conflict`
- `too_many_requests`, `internal_error`

---

## 10. Observability

### 10.1 Logging
- Structured logs (JSON) with `correlation_id`, `user_id` (if known), `client_type`, `ip`, `device_id`.
- Never log passwords, refresh tokens, or full access tokens.

### 10.2 Metrics
- Login success/failure counts, lockouts, refresh counts, reuse detections.
- P50/P95 latency per endpoint, DB/Redis error rates.

### 10.3 Tracing
- Propagate distributed tracing headers from Gateway to Auth and onward.

---

## 11. Non-Functional Requirements

- Availability: supports operator use; target 99.9% (deployment-dependent).
- Latency: login/refresh P95 < 500 ms (normal load), introspection P95 < 200 ms.
- Scalability: stateless API layer with horizontally scalable replicas.
- Data integrity: transactional updates for token rotation and revocation.

---

## 12. Deployment Notes

- Containerized service with:
  - `AUTH_DB_URL`, `REDIS_URL` (optional), `JWT_KEY_PROVIDER`, `JWKS_KID_ACTIVE`
  - `ACCESS_TOKEN_TTL`, `REFRESH_TOKEN_TTL`, `MAX_SESSIONS_PER_USER`
- Run migrations on deploy (managed job).
- Key rotation procedure:
  1. Publish new key (new `kid`) alongside old key in JWKS
  2. Start signing new tokens with new key
  3. Retire old key after max token lifetime

---

## 13. Open Decisions / Configuration Knobs

- Whether permissions are embedded as full lists (`permissions`) or compressed scopes (`scope`).
- Whether to require introspection for specific high-risk operations.
- MFA requirements for admin accounts.
- User directory source-of-truth (Auth vs. Admin & System Config).
