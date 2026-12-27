# Development Setup Runbook

## Prerequisites

- **Python**: 3.12 or higher
- **Node.js**: 20 LTS or higher (with npm)
- **PostgreSQL**: 16+ (via Docker Compose or local installation)

## 1. Environment Configuration

Copy `.env.example` to `.env` in the repository root and set local secrets (never commit `.env`):

```powershell
Copy-Item .env.example .env
```

Generate a cryptographically random `QSHIELD_SECRET_KEY` (at least 32 characters):

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Update `.env` with `QSHIELD_SECRET_KEY`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, and matching `QSHIELD_DATABASE_URL`.

## 2. Start PostgreSQL (Docker Compose)

```powershell
docker compose --env-file .env -f infra/docker/docker-compose.yml up -d postgres
```

Verify the PostgreSQL container is healthy before running migrations or the API.

## 3. Backend Setup

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

Run Alembic migrations (once schema revisions exist):

```powershell
alembic upgrade head
```

Start the backend API in development mode:

```powershell
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Verify health endpoints:
- `GET http://127.0.0.1:8000/health`
- `GET http://127.0.0.1:8000/api/v1/health/live`
- `GET http://127.0.0.1:8000/api/v1/health/ready`
- `GET http://127.0.0.1:8000/api/v1/health/modules`
- `GET http://127.0.0.1:8000/api/v1/observability/metrics` (requires RS256 bearer JWT with `observability:metrics:read`)
- `GET http://127.0.0.1:8000/api/v1/audit/events` and `/api/v1/audit/verify` (requires `audit:event:read` / `audit:chain:verify`)

## 4. Backend Verification Commands

```powershell
cd backend
ruff check .
ruff format --check .
mypy app tests
pytest
```

## 5. Frontend Setup & Verification

```powershell
cd frontend
npm install
npm run typecheck
npm run build
npm run dev
```

The Vite development server proxies `/api` requests to `http://127.0.0.1:8000` (configurable via `VITE_API_PROXY_TARGET`).
