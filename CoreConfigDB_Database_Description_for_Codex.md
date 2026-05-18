# CoreConfigDB — Database Description for Codex

**Project:** CrestView  
**Database:** `crestview_core_config`  
**Target DBMS:** MySQL 8.0+ / InnoDB / `utf8mb4`  
**Primary script:** `CoreConfigDB_MySQL_Run_v2.sql`  
**Purpose of this document:** Give Codex and backend developers enough context to understand, maintain, and safely modify the CoreConfigDB schema and related SQL scripts.

---

## 1. Executive Summary

CoreConfigDB is the shared configuration and master-data database for CrestView. It stores stable platform configuration used by multiple backend services, including identity, access control, locations, devices, workflow definitions, AI watchlists, AI rules, licensing, feature flags, and global system configuration.

CoreConfigDB is **not** intended to store high-volume operational events or runtime histories. Runtime incidents, AI detections, health time series, exported media, audit logs, and analytics search data should be stored in their dedicated stores.

Use CoreConfigDB for:

- User, role, permission, and location-access configuration.
- Device and location master data.
- Workflow template definitions, not workflow execution state.
- AI watchlist definitions, rule configuration, schedule configuration, and camera bindings.
- License and global configuration values.
- Feature flags and tenant-level platform settings.

Do not use CoreConfigDB for:

- Incident runtime records.
- AI event metadata or detection result history.
- Video, images, snapshots, or exported report files.
- Immutable audit/event logs.
- Monitoring time-series metrics.

---

## 2. Physical Database Model

The MySQL implementation uses a **single database** named:

```sql
crestview_core_config
```

Logical schemas from the architecture are represented using table prefixes:

| Logical Schema | MySQL Table Prefix | Responsibility |
|---|---|---|
| `admin` | `admin_` | Tenants, licensing, system configuration, feature flags |
| `iam` | `iam_` | Users, roles, permissions, sessions, refresh tokens, access control |
| `asset` | `asset_` | Location tree, device registry, device groups |
| `wf` | `wf_` | Workflow template definitions and action catalog |
| `ai` | `ai_` | Watchlists, AI rules, schedules, camera-rule bindings |

The current script uses `CHAR(36)` UUID strings instead of `BINARY(16)` to keep the schema readable and simple for development.

All timestamps are stored as UTC using `DATETIME(6)`. The script sets:

```sql
SET time_zone = '+00:00';
```

---

## 3. Global Design Rules

### 3.1 ID Strategy

All major entities use UUID-compatible `CHAR(36)` primary keys.

Examples:

- `user_id`
- `role_id`
- `location_id`
- `device_id`
- `template_id`
- `rule_id`
- `watchlist_id`

For inserted seed records, UUIDs may be generated with MySQL `UUID()` unless deterministic IDs are required.

### 3.2 Tenant Model

The database supports tenant-aware data using `tenant_id`.

The default system tenant is:

```text
00000000-0000-0000-0000-000000000000
```

Tenant master data lives in:

```text
admin_tenants
```

Most business tables include `tenant_id`. In MySQL, tenant isolation must be enforced by the application/service layer because MySQL does not provide PostgreSQL-style row-level security.

### 3.3 Soft Delete Model

Many master-data tables use soft delete:

```sql
deleted_at DATETIME(6) NULL
```

To allow unique values to be reused after soft delete, selected tables use a generated column:

```sql
active_record TINYINT GENERATED ALWAYS AS (
  CASE WHEN deleted_at IS NULL THEN 1 ELSE NULL END
) STORED
```

Unique keys then include `active_record`, for example:

```sql
UNIQUE KEY ux_iam_users_tenant_username_active
  (tenant_id, username, active_record)
```

This relies on MySQL behavior where `NULL` values are allowed multiple times in a unique index.

### 3.4 Optimistic Locking

Several configuration tables include:

```sql
row_version BIGINT NOT NULL DEFAULT 1
```

Application services should increment `row_version` during updates and use it to detect lost updates from concurrent Admin UI edits.

### 3.5 JSON Fields

The schema uses MySQL `JSON` for flexible configuration payloads, metadata, device capabilities, AI rule configs, schedules, and feature-flag rules.

Codex should not blindly move heavily queried JSON attributes into JSON only. If a JSON attribute becomes a frequent filter/sort/join field, prefer a normal column or generated indexed column.

---

## 4. Service Ownership

Direct cross-service writes should be avoided. Each service should write only to tables it owns.

| Service | Primary Tables Owned |
|---|---|
| Auth & Identity Service | `iam_users`, `iam_auth_sessions`, `iam_refresh_tokens`, `iam_login_attempts`, `iam_password_reset_tokens`, `iam_service_principals` |
| Admin & System Config Service | `admin_tenants`, `admin_license`, `admin_system_config`, `admin_feature_flags`, `iam_roles`, `iam_permissions`, `iam_user_roles`, `iam_role_permissions` |
| Location & Device Service | `asset_locations`, `asset_devices`, `asset_device_groups`, `asset_device_group_members` |
| Incident & Workflow Service | `wf_workflow_templates`, `wf_workflow_steps`, `wf_action_catalog`, `wf_incident_type_mapping` |
| AI Config & Watchlist Service | `ai_watchlists`, `ai_watchlist_items`, `ai_analytics_rules`, `ai_schedules`, `ai_rule_camera_bindings`, `ai_watchlist_incident_mapping` |

Cross-service reads should prefer APIs. Views may be used for reporting/read-only access when needed.

---

## 5. Table Groups and Responsibilities

## 5.1 Admin Tables

### `admin_tenants`

Tenant master table.

Stores the available tenants and their lifecycle state.

Important columns:

| Column | Description |
|---|---|
| `tenant_id` | Tenant UUID. Primary key. |
| `tenant_code` | Human/system-readable tenant code. Unique among active tenants. |
| `tenant_name` | Display name. |
| `status` | `ACTIVE`, `DISABLED`, or `DELETED`. |
| `metadata` | Optional JSON metadata. |
| `deleted_at` | Soft-delete marker. |

Notes for Codex:

- Always create tenant records before inserting tenant-scoped records.
- The default tenant should exist before seed roles, permissions, system config, and license data.

### `admin_license`

Stores license information per tenant.

Important columns:

| Column | Description |
|---|---|
| `license_id` | License row UUID. |
| `tenant_id` | Tenant that owns the license. |
| `license_key_hash` | Hash of the license key. Do not store raw license keys. |
| `edition` | Product edition. |
| `max_cameras` | Licensed camera count. |
| `max_ai_channels` | Licensed AI channel count. |
| `expires_at` | License expiration time. |
| `status` | `ACTIVE`, `EXPIRED`, `REVOKED`, or `GRACE`. |

### `admin_system_config`

Stores global and tenant-specific configuration values.

Important columns:

| Column | Description |
|---|---|
| `config_id` | UUID primary key. |
| `tenant_id` | Tenant scope. |
| `config_key` | Configuration key. Unique per tenant. |
| `value` | JSON value. |
| `description` | Human-readable explanation. |
| `updated_by` | Optional user who last changed it. |

Typical keys:

- `auth.access_token_ttl_seconds`
- `auth.refresh_token_ttl_seconds`
- `auth.login.max_failed_attempts`
- `auth.login.lockout_minutes`
- `auth.password.min_length`

Codex should preserve JSON validity when updating seed data.

### `admin_feature_flags`

Stores feature flags per tenant.

Important columns:

| Column | Description |
|---|---|
| `flag_id` | UUID primary key. |
| `tenant_id` | Tenant scope. |
| `flag_key` | Unique feature key per tenant. |
| `enabled` | Boolean flag state. |
| `rules` | Optional JSON rollout rules. |

---

## 5.2 IAM Tables

### `iam_users`

Stores user accounts.

Important columns:

| Column | Description |
|---|---|
| `user_id` | User UUID. |
| `tenant_id` | Tenant scope. |
| `username` | Login name. Unique among active users per tenant. |
| `display_name` | Name shown in UI. |
| `email` | Optional email. Unique among active users per tenant. |
| `phone` | Optional phone number. |
| `status` | `ACTIVE`, `DISABLED`, `LOCKED`, `PENDING`, or `DELETED`. |
| `password_hash` | Password hash. Nullable for external IdP users. |
| `password_algo` | Hash algorithm such as `argon2id` or `bcrypt`. |
| `password_changed_at` | Last password change timestamp. |
| `password_expires_at` | Optional password expiry. |
| `mfa_enabled` | MFA enabled flag. |
| `failed_login_count` | Failed login counter. |
| `locked_until` | Temporary lockout timestamp. |
| `last_login_at` | Last successful login time. |
| `last_login_ip` | Last login IP address. |
| `org_unit` | Optional organization unit. |
| `deleted_at` | Soft-delete marker. |

Codex must never add plaintext password columns. Passwords must always be stored as hashes.

### `iam_roles`

Stores role definitions.

Important columns:

| Column | Description |
|---|---|
| `role_id` | Role UUID. |
| `tenant_id` | Tenant scope. |
| `role_code` | Stable machine-readable role code. Unique among active roles per tenant. |
| `role_name` | Display name. |
| `description` | Optional description. |
| `is_system_role` | Whether this is a protected built-in role. |
| `is_active` | Whether role is assignable/effective. |

Typical seeded roles:

- `system_admin`
- `operator`
- `incident_operator`
- `wall_operator`
- `viewer`

### `iam_permissions`

Stores the permission catalog.

Important columns:

| Column | Description |
|---|---|
| `perm_id` | Permission UUID. |
| `perm_code` | Stable permission key. Globally unique. |
| `perm_name` | Human-readable name. |
| `resource` | Resource group such as `camera`, `incident`, `ai`, `wall`, `report`, `iam`. |
| `action` | Action such as `read`, `write`, `manage`, `control`, `export`. |
| `module` | UI/backend module grouping. |
| `is_system_permission` | Whether permission is built-in. |
| `is_active` | Whether permission can be used. |

Codex should treat `perm_code` as API contract data. Renaming permission codes may break authorization checks.

### `iam_user_roles`

Many-to-many mapping between users and roles.

Important columns:

| Column | Description |
|---|---|
| `user_id` | FK to `iam_users`. |
| `role_id` | FK to `iam_roles`. |
| `assigned_by` | Optional FK to assigning user. |
| `assigned_at` | Assignment time. |
| `expires_at` | Optional role expiration. |

Primary key:

```text
(user_id, role_id)
```

### `iam_role_permissions`

Many-to-many mapping between roles and permissions.

Important columns:

| Column | Description |
|---|---|
| `role_id` | FK to `iam_roles`. |
| `perm_id` | FK to `iam_permissions`. |
| `assigned_by` | Optional FK to assigning user. |
| `assigned_at` | Assignment time. |

Primary key:

```text
(role_id, perm_id)
```

### `iam_auth_sessions`

Stores login sessions per user/device/client.

Important columns:

| Column | Description |
|---|---|
| `session_id` | Session UUID. |
| `user_id` | FK to `iam_users`. |
| `device_id` | Optional client/device identifier. |
| `client_type` | `operator`, `admin`, `wall`, `service`, etc. |
| `ip_addr` | IPv4/IPv6 string. |
| `user_agent` | Client user agent. |
| `status` | `ACTIVE`, `REVOKED`, `EXPIRED`, `LOGOUT`, or `REUSED_TOKEN_DETECTED`. |
| `issued_at` | Session issue timestamp. |
| `last_seen_at` | Last activity/refresh timestamp. |
| `expires_at` | Absolute session expiry. |
| `revoked_at` | Revocation timestamp. |
| `revoke_reason` | Reason for revocation. |

### `iam_refresh_tokens`

Stores refresh token hashes and rotation metadata.

Important columns:

| Column | Description |
|---|---|
| `token_id` | Refresh-token row UUID. |
| `session_id` | FK to `iam_auth_sessions`. |
| `user_id` | FK to `iam_users`. |
| `token_hash` | Unique hash of refresh token. Never store raw tokens. |
| `token_family_id` | UUID grouping all rotated tokens in a family. |
| `parent_token_id` | Previous token in the rotation chain. |
| `issued_at` | Token issue time. |
| `expires_at` | Token expiry. |
| `last_used_at` | Last time token was used. |
| `revoked_at` | Revocation time. |
| `revoke_reason` | Revocation reason. |
| `replaced_by_token_id` | New token created by rotation. |
| `created_ip` | IP used when token was created. |
| `last_ip` | Last IP used. |

Codex must preserve refresh token rotation semantics. Replacing this table with a single token column on the session table would break reuse detection.

### `iam_login_attempts`

Stores login attempts for brute-force detection and security review.

Important columns:

| Column | Description |
|---|---|
| `attempt_id` | Attempt UUID. |
| `tenant_id` | Tenant scope. |
| `username` | Attempted username, even if no user exists. |
| `user_id` | Nullable FK to matched user. |
| `ip_addr` | IPv4/IPv6 string. |
| `user_agent` | User agent. |
| `client_type` | Client type. |
| `device_id` | Optional device identifier. |
| `success` | Whether login succeeded. |
| `failure_reason` | Failure reason. |
| `attempted_at` | Attempt timestamp. |

### `iam_password_reset_tokens`

Stores password reset token hashes.

Important columns:

| Column | Description |
|---|---|
| `reset_token_id` | Reset token UUID. |
| `user_id` | FK to `iam_users`. |
| `token_hash` | Unique hash of reset token. |
| `requested_at` | Request timestamp. |
| `expires_at` | Expiry timestamp. |
| `used_at` | Timestamp when token was consumed. |
| `requested_ip` | Request IP. |
| `user_agent` | User agent. |

### `iam_service_principals`

Stores non-human service principals/API clients.

Important columns:

| Column | Description |
|---|---|
| `service_principal_id` | UUID primary key. |
| `client_id` | Public client identifier. Unique among active service principals. |
| `client_name` | Display name. |
| `client_secret_hash` | Hash of client secret, if used. |
| `status` | `ACTIVE`, `DISABLED`, or `DELETED`. |

### `iam_role_location_access`

Maps roles to accessible locations.

Important columns:

| Column | Description |
|---|---|
| `tenant_id` | Tenant guard. |
| `role_id` | Role granted access. |
| `location_id` | Location granted. |
| `access_level` | `VIEW`, `CONTROL`, or `MANAGE`. |
| `assigned_by` | Optional assigning user. |
| `assigned_at` | Assignment time. |

Primary key:

```text
(role_id, location_id)
```

Tenant guard foreign keys are used to prevent cross-tenant role/location assignments.

### `iam_user_location_access`

Maps individual users to accessible locations.

Important columns:

| Column | Description |
|---|---|
| `tenant_id` | Tenant guard. |
| `user_id` | User granted access. |
| `location_id` | Location granted. |
| `access_level` | `VIEW`, `CONTROL`, or `MANAGE`. |
| `assigned_by` | Optional assigning user. |
| `assigned_at` | Assignment time. |
| `expires_at` | Optional direct access expiry. |

Use this for explicit overrides or temporary access. Prefer role-based access for normal authorization.

---

## 5.3 Asset Tables

### `asset_locations`

Stores hierarchical location master data.

Important columns:

| Column | Description |
|---|---|
| `location_id` | Location UUID. |
| `tenant_id` | Tenant scope. |
| `parent_location_id` | Nullable self-reference. |
| `location_type` | `SITE`, `BUILDING`, `FLOOR`, `ZONE`, `AREA`, `ROOM`, or `CUSTOM`. |
| `name` | Location display name. |
| `code` | Optional location code. Unique among active locations per tenant. |
| `path` | Materialized hierarchy path for prefix queries. |
| `geo_point` | JSON point, usually `{lat, lon, alt}`. |
| `geo_polygon` | Optional GeoJSON-like boundary. |
| `emap_ref` | EMAP/floor-plan object key or URL. |
| `metadata` | Additional JSON metadata. |
| `deleted_at` | Soft-delete marker. |

Codex must preserve the self-referencing FK and tenant composite key used by access tables.

### `asset_devices`

Stores device registry master data.

Important columns:

| Column | Description |
|---|---|
| `device_id` | Device UUID. |
| `tenant_id` | Tenant scope. |
| `device_type` | `CAMERA`, `NVR`, `VMS`, `AI_SERVER`, `WALL`, `SENSOR`, or `GENERIC`. |
| `name` | Device display name. |
| `code` | Optional device code. Unique among active devices per tenant. |
| `location_id` | Nullable FK to `asset_locations`. |
| `vendor` | Vendor/brand. |
| `model` | Device model. |
| `serial_no` | Serial number. |
| `external_refs` | JSON references to external VMS/NVR IDs. |
| `network` | JSON network settings. Sensitive values should be encrypted before storage. |
| `capabilities` | JSON capabilities such as PTZ, playback, AI support. |
| `camera_geo` | JSON camera geometry such as heading, tilt, FOV, coverage polygon. |
| `tags` | JSON array of tags. |
| `ma_expires_at` | Maintenance agreement expiry date/time. |

Operational status history does not belong here. Use StatusDB/MonitoringDB for status time-series data.

### `asset_device_groups`

Stores groups of devices.

Important columns:

| Column | Description |
|---|---|
| `group_id` | Group UUID. |
| `tenant_id` | Tenant scope. |
| `group_type` | `VIEW_GROUP`, `MAINTENANCE`, or `CUSTOM`. |
| `name` | Group name. |
| `metadata` | JSON metadata such as saved layout. |

### `asset_device_group_members`

Many-to-many mapping between groups and devices.

Important columns:

| Column | Description |
|---|---|
| `group_id` | FK to `asset_device_groups`. |
| `device_id` | FK to `asset_devices`. |
| `sort_order` | Optional display/order position. |
| `metadata` | JSON per-member metadata. |

Primary key:

```text
(group_id, device_id)
```

---

## 5.4 Workflow Tables

### `wf_workflow_templates`

Stores workflow/procedure definitions, not runtime executions.

Important columns:

| Column | Description |
|---|---|
| `template_id` | Workflow template UUID. |
| `tenant_id` | Tenant scope. |
| `name` | Template name. |
| `description` | Optional description. |
| `version` | Template version. |
| `status` | `DRAFT`, `ACTIVE`, or `RETIRED`. |
| `created_by` | Optional FK to `iam_users`. |

### `wf_workflow_steps`

Stores ordered steps for workflow templates.

Important columns:

| Column | Description |
|---|---|
| `step_id` | Step UUID. |
| `template_id` | FK to workflow template. |
| `seq_no` | Step order within template. |
| `step_type` | `TASK`, `APPROVAL`, `NOTIFY`, `INTEGRATION`, or `TIMER`. |
| `name` | Step display name. |
| `config` | JSON step parameters. |

Unique key:

```text
(template_id, seq_no)
```

### `wf_action_catalog`

Catalog of supported workflow actions.

Important columns:

| Column | Description |
|---|---|
| `action_code` | Stable action key. Primary key. |
| `name` | Display name. |
| `description` | Description. |
| `config_schema` | JSON schema-like config definition. |
| `is_active` | Whether action can be used. |

### `wf_incident_type_mapping`

Maps incident types to workflow templates.

Important columns:

| Column | Description |
|---|---|
| `mapping_id` | Mapping UUID. |
| `tenant_id` | Tenant scope. |
| `incident_type` | Incident type key. |
| `template_id` | FK to workflow template. |
| `priority` | Selection priority. |
| `enabled` | Whether mapping is active. |

---

## 5.5 AI Configuration Tables

### `ai_watchlists`

Stores watchlist definitions.

Important columns:

| Column | Description |
|---|---|
| `watchlist_id` | Watchlist UUID. |
| `tenant_id` | Tenant scope. |
| `name` | Watchlist name. |
| `category` | `PERSON`, `VEHICLE`, `OBJECT`, or `CUSTOM`. |
| `description` | Optional description. |
| `status` | `ACTIVE` or `INACTIVE`. |

### `ai_watchlist_items`

Stores items inside watchlists.

Important columns:

| Column | Description |
|---|---|
| `item_id` | Item UUID. |
| `watchlist_id` | FK to watchlist. |
| `external_key` | Optional external repository reference. |
| `labels` | JSON labels array. |
| `attributes` | JSON attributes such as plate number, color, object type. |
| `media_ref` | Optional object storage key for reference image. |
| `valid_from` | Optional validity start. |
| `valid_to` | Optional validity end. |

### `ai_analytics_rules`

Stores AI rule definitions.

Important columns:

| Column | Description |
|---|---|
| `rule_id` | Rule UUID. |
| `tenant_id` | Tenant scope. |
| `name` | Rule name. |
| `engine_type` | `PERSON`, `VEHICLE`, `OBJECT`, `LPR`, `TRACKING`, or `CUSTOM`. |
| `rule_type` | Rule key such as `INTRUSION`, `LINE_CROSS`, `LOITER`, `WATCHLIST_MATCH`. |
| `severity` | `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. |
| `config` | JSON rule config, including ROI/line/threshold/model params. |
| `enabled` | Whether rule is active. |

### `ai_schedules`

Stores reusable rule schedules.

Important columns:

| Column | Description |
|---|---|
| `schedule_id` | Schedule UUID. |
| `tenant_id` | Tenant scope. |
| `name` | Schedule name. |
| `timezone` | IANA-like timezone string. |
| `cron` | Optional cron expression. |
| `weekly_mask` | Optional JSON weekly schedule windows. |

### `ai_rule_camera_bindings`

Binds AI rules to camera devices and optional schedules.

Important columns:

| Column | Description |
|---|---|
| `binding_id` | Binding UUID. |
| `tenant_id` | Tenant scope. |
| `rule_id` | FK to AI rule. |
| `device_id` | FK to camera device. |
| `schedule_id` | Optional FK to schedule. |
| `enabled` | Binding enabled flag. |

Unique key:

```text
(rule_id, device_id, active_record)
```

Codex should preserve this uniqueness rule so the same active rule cannot be bound to the same camera more than once.

### `ai_watchlist_incident_mapping`

Maps watchlists to incident types and optional workflow templates.

Important columns:

| Column | Description |
|---|---|
| `mapping_id` | Mapping UUID. |
| `tenant_id` | Tenant scope. |
| `watchlist_id` | FK to watchlist. |
| `incident_type` | Incident type generated on match. |
| `template_id` | Optional workflow template. |
| `priority` | Selection priority. |
| `enabled` | Whether mapping is active. |

---

## 6. Views

### `v_iam_user_effective_permissions`

Read model for effective user permissions from user-role and role-permission mappings.

Expected use:

- Auth service can use this as a convenience read model.
- API Gateway or Admin APIs may use it for permission inspection.

Do not write to this view.

### `v_ai_active_rule_camera_config`

Read model for active AI rule-camera configuration.

Expected use:

- AI Config service and AI engines can read active rule/camera/schedule configs.
- Reporting/admin tools can inspect what AI rules are enabled on which cameras.

Do not write to this view.

---

## 7. Critical Workflows

## 7.1 Login

Typical Auth Service flow:

1. Look up active user by `tenant_id` and `username`.
2. Reject if user is `DISABLED`, `DELETED`, locked, or soft-deleted.
3. Verify password against `password_hash` using `password_algo`.
4. Insert one row in `iam_login_attempts`.
5. On success:
   - Reset `failed_login_count`.
   - Update `last_login_at` and `last_login_ip`.
   - Insert `iam_auth_sessions`.
   - Insert initial `iam_refresh_tokens` row.
   - Issue access JWT and opaque refresh token.
6. On failure:
   - Increment `failed_login_count`.
   - Lock user if policy threshold is reached.

## 7.2 Refresh Token Rotation

This workflow must be transactional.

Recommended flow:

1. Hash presented refresh token.
2. Select matching `iam_refresh_tokens` row with row lock.
3. Validate token is not expired and not revoked.
4. Validate parent session is active.
5. Revoke current refresh token.
6. Insert new refresh token in the same `token_family_id`.
7. Set `replaced_by_token_id` on old token.
8. Update `iam_auth_sessions.last_seen_at`.
9. Commit transaction.
10. Issue new access JWT and new opaque refresh token.

If a revoked token is presented again:

1. Treat as reuse detection.
2. Revoke all tokens in the same `token_family_id`.
3. Mark session as `REUSED_TOKEN_DETECTED`.
4. Require re-login.

## 7.3 Logout

Typical flow:

1. Identify session from refresh token or authenticated user context.
2. Revoke the relevant refresh token family.
3. Mark `iam_auth_sessions.status = 'LOGOUT'` or `REVOKED`.
4. Optionally blacklist current access token outside CoreConfigDB if immediate access-token revocation is required.

## 7.4 Location Access Check

Effective location access can come from:

- Role-level location access: `iam_role_location_access`.
- User-level location access: `iam_user_location_access`.

Application services should combine both sources and apply the highest effective access level.

Suggested precedence:

```text
MANAGE > CONTROL > VIEW
```

Expired direct user access should be ignored.

---

## 8. Seed Data Expectations

The runnable script should seed:

- Default system tenant.
- Permission catalog.
- Default roles.
- Role-permission mappings.
- Baseline auth/system configuration.

The script intentionally should not seed a real admin password hash directly into source control.

If an initial admin user is needed, use a separate environment-specific script or secure bootstrap process.

---

## 9. Migration and Script Safety

The current `CoreConfigDB_MySQL_Run_v2.sql` is a destructive bootstrap script. It includes `DROP TABLE IF EXISTS` statements.

Use it for:

- Local development.
- Test environments.
- First-time bootstrap before data exists.

Do not use it directly for:

- Production upgrades.
- Existing customer databases.
- Environments with live data.

For production, split migrations into forward-only files such as:

```text
V001__create_database.sql
V002__create_admin_tenants.sql
V003__create_iam_users_roles_permissions.sql
V004__create_iam_sessions_refresh_tokens.sql
V005__create_asset_locations_devices.sql
V006__create_workflow_tables.sql
V007__create_ai_config_tables.sql
V008__create_admin_config_license_flags.sql
V009__create_views.sql
V010__seed_default_permissions.sql
V011__seed_default_roles.sql
V012__seed_baseline_system_config.sql
```

---

## 10. Rules for Codex When Editing SQL

Codex should follow these rules when modifying schema or migration scripts:

1. Do not store raw passwords, refresh tokens, reset tokens, client secrets, or license keys.
2. Do not remove `tenant_id` from tenant-scoped tables.
3. Do not remove tenant guard constraints from location access mappings.
4. Do not replace refresh token rotation tables with a single session token column.
5. Do not rename `perm_code` values casually; they are authorization contracts.
6. Preserve soft-delete uniqueness strategy unless replacing it consistently across all affected tables.
7. Preserve `row_version` for Admin-edited configuration tables.
8. Keep destructive bootstrap scripts separate from production migration scripts.
9. Do not add incident runtime, AI detection history, or monitoring time-series tables to CoreConfigDB.
10. Prefer normal columns over JSON when a field is frequently filtered, sorted, joined, or constrained.
11. Keep all timestamps in UTC.
12. Use `utf8mb4` for all tables.
13. Use InnoDB for foreign-key support.
14. Ensure new foreign keys do not create circular bootstrap problems.
15. Update views if the underlying schema changes.

---

## 11. Integration Boundaries

### Auth & Identity Service

Reads/writes IAM tables. Issues JWTs and refresh tokens. Uses user-role-permission and location access tables for authorization claims and access checks.

### API Gateway / BFF

Should not write to CoreConfigDB directly. It may validate tokens, forward claims, and call Auth/Admin APIs.

### Location & Device Service

Owns asset tables. Provides camera/location/device APIs to VMS, GIS, AI, Dashboard, and Admin services.

### AI Config & Watchlist Service

Owns AI config tables. AI engines should consume published configs through service APIs, views, or change events.

### Incident & Workflow Service

Owns workflow definition tables in CoreConfigDB. Incident runtime state should be stored in IncidentDB, not CoreConfigDB.

### Reporting Service

May read through views or service APIs. Generated reports should be stored in object storage, not CoreConfigDB.

---

## 12. Common Query Patterns

### Effective User Permissions

Use view:

```sql
SELECT *
FROM v_iam_user_effective_permissions
WHERE tenant_id = ?
  AND user_id = ?;
```

### Active Camera Devices by Location

```sql
SELECT *
FROM asset_devices
WHERE tenant_id = ?
  AND device_type = 'CAMERA'
  AND location_id = ?
  AND deleted_at IS NULL;
```

### Active AI Rule Bindings

Use view:

```sql
SELECT *
FROM v_ai_active_rule_camera_config
WHERE tenant_id = ?
  AND binding_enabled = 1;
```

### Active User Location Access

Role-based:

```sql
SELECT rla.*
FROM iam_role_location_access rla
JOIN iam_user_roles ur ON ur.role_id = rla.role_id
WHERE rla.tenant_id = ?
  AND ur.user_id = ?;
```

Direct user-based:

```sql
SELECT ula.*
FROM iam_user_location_access ula
WHERE ula.tenant_id = ?
  AND ula.user_id = ?
  AND (ula.expires_at IS NULL OR ula.expires_at > UTC_TIMESTAMP(6));
```

---

## 13. Known Open Decisions

The current design intentionally leaves some implementation choices open:

| Decision | Current Default | Alternative |
|---|---|---|
| UUID storage | `CHAR(36)` | `BINARY(16)` for better performance |
| Tenant isolation | Application/service layer | Separate DB per tenant or custom enforcement |
| Audit storage | External Log & Audit Store | Add local audit/event tables if required |
| Initial admin user | Separate secure bootstrap | Seed placeholder only, never real password |
| JSON search strategy | JSON columns | Generated columns or normalized tables for heavy filters |
| Production migration strategy | Not in bootstrap script | Flyway/Liquibase forward-only migrations |

---

## 14. Minimal Validation Checklist

After running or modifying the SQL script, validate:

```sql
SELECT COUNT(*) FROM admin_tenants;
SELECT COUNT(*) FROM iam_permissions;
SELECT COUNT(*) FROM iam_roles;
SELECT COUNT(*) FROM iam_role_permissions;
SHOW FULL TABLES WHERE Table_type = 'VIEW';
```

Also verify:

- All tables use InnoDB.
- All tables use `utf8mb4` collation.
- Views compile successfully.
- Foreign keys are present.
- Seed permissions are available.
- Default tenant exists.
- No real secrets are checked into the SQL file.

---

## 15. Summary for Codex

CoreConfigDB is the configuration and master-data database for CrestView. Its most important responsibilities are IAM/RBAC, location/device registry, workflow definitions, AI watchlist/rule configuration, licensing, tenants, feature flags, and system configuration.

When editing the schema, preserve security and authorization semantics first: password/token hashing, RBAC contracts, tenant isolation, location access, refresh token rotation, and soft-delete uniqueness. Do not mix runtime event data into this database.
