# CrestView Auth Service

This repository contains a generated Auth & Identity Service skeleton based on `Auth.md` and `CoreConfigDB_Database_Description_for_Codex.md`.

## What Is Implemented

- REST API entrypoint with FastAPI.
- Login, refresh-token rotation, logout, `/auth/me`, token introspection, and JWKS endpoints.
- IAM admin endpoints for users, roles, permissions, role permissions, and user roles.
- SQLAlchemy models mapped to the documented `iam_*` tables.
- Password hashing using Argon2id with bcrypt verification fallback.
- Asymmetric JWT signing support with PEM keys and JWKS output.
- Refresh-token hashing, rotation metadata, and reuse detection.
- Standard error envelope with correlation IDs.

## Run Locally

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
uvicorn crestview_auth.main:app --reload --port 8010
```

Configure environment variables before using a real database:

```powershell
$env:AUTH_DB_URL="mysql+pymysql://user:password@localhost:3306/crestview_core_config"
$env:JWT_PRIVATE_KEY_PEM="-----BEGIN PRIVATE KEY-----`n...`n-----END PRIVATE KEY-----"
$env:JWT_PUBLIC_KEY_PEM="-----BEGIN PUBLIC KEY-----`n...`n-----END PUBLIC KEY-----"
```

Or use the provided script:

```powershell
.\scripts\run_auth_service.ps1 -Install -Reload
```

## Run Tests

Install the development dependencies and run the test suite:

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest
```

Or use the provided test script:

```powershell
.\scripts\test.ps1 -Install
```

For subsequent runs, the install step can be skipped:

```powershell
.\scripts\test.ps1
```

## Important Gaps

The Markdown specifications do not decide tenant resolution, MFA, real audit/event transport, Redis blacklist behavior, or production migration tooling. Those are represented as config and integration boundaries in this codebase rather than guessed.
