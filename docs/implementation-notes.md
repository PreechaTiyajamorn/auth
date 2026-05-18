# Implementation Notes

## Generated Scope

The code in this repository implements the portions of `Auth.md` that can be built from the available specifications without deciding external platform choices:

- Auth endpoints:
  - `POST /auth/login`
  - `POST /auth/refresh`
  - `POST /auth/logout`
  - `GET /auth/me`
  - `POST /auth/introspect`
  - `GET /.well-known/jwks.json`
- IAM admin endpoints:
  - user list/create/get/update/disable/enable/reset-password/delete
  - role list/create/get/update/delete
  - permission list
  - replace role permissions
  - replace user roles
- SQLAlchemy ORM mappings for the IAM tables documented in CoreConfigDB.
- Development bootstrap script for default permissions, system admin role, and optional admin user.

## Intentional Boundaries

The generated implementation does not invent these production decisions:

- External audit/event publishing.
- Redis-backed access-token blacklist.
- MFA and external IdP integration.
- Tenant discovery rules beyond optional `tenant_id` in login and `DEFAULT_TENANT_ID`.
- Forward-only production migrations.
- Admin password bootstrap policy for secure environments.

## Database

`AUTH_DB_URL` defaults to a local SQLite database so tests and development can start without MySQL. Shared environments should use:

```text
mysql+pymysql://user:password@host:3306/crestview_core_config
```

The ORM models assume table names and column semantics from `CoreConfigDB_Database_Description_for_Codex.md`. If the real SQL script differs, update the ORM mappings before deploying.

## JWT Keys

Production must provide stable PEM keys:

```text
JWT_PRIVATE_KEY_PEM
JWT_PUBLIC_KEY_PEM
JWKS_KID_ACTIVE
```

If no key is provided, the service generates an in-memory development key on startup. Tokens signed with that key will stop validating after restart.

