# Multi-Tenant SaaS Backend

A FastAPI-based backend scaffold for a multi-tenant SaaS platform, with middleware for authentication, tenant context, rate limiting, logging, and usage metering.

## What it does

- Starts a FastAPI application (`main.py`) with a lifespan hook and structured JSON logging (structlog).
- Configures a middleware stack (logging, authentication, tenant context, rate limiting, metering).
- Includes project structure for API routes, models, services, Alembic migrations, Terraform, and tests.
- Provides Docker/Docker Compose and Makefile-based development scaffolding.

> Note: In the current `main.py`, API routers are present in the codebase structure but are not registered yet (router registration is marked as TODO).

## Tech stack

- Python, FastAPI, Uvicorn
- PostgreSQL (async SQLAlchemy engine via project modules)
- Redis / Celery-related components (present in dependencies/config/middleware)
- Alembic (migrations)
- Docker / Docker Compose
- Pytest

## Project layout

- `app/` – application code (config, database, middleware, routes/models/services modules)
- `alembic/` – database migrations
- `tests/` – tests (configured via `pytest.ini` / `pyproject.toml`)
- `terraform/` – infrastructure scaffolding
- `main.py` – FastAPI entry point
- `docker-compose.yml`, `Dockerfile`, `Makefile` – local/dev tooling

## Setup

### Prerequisites

- Python 3.11+ (per `pyproject.toml`)
- PostgreSQL and Redis (as required by configured settings/middleware)

### Install

```bash
python -m venv .venv
# Windows PowerShell
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
# or for development
pip install -r requirements-dev.txt
```

### Configure

Copy the example environment file and adjust values:

```bash
copy .env.example .env
```

Configuration is loaded via `app.config.settings` (see `app/config.py` and `.env.example`).

## Run

```bash
python main.py
```

Or:

```bash
uvicorn main:app --reload
```

When running, the app exposes:
- `GET /` – basic API info
- `/docs` – Swagger UI
- `/redoc` – ReDoc
- `/openapi.json` – OpenAPI schema

## Usage example

```bash
curl http://localhost:8000/
```

Example response shape:

```json
{
  "name": "Multi-Tenant SaaS Platform API",
  "version": "1.0.0",
  "environment": "...",
  "docs": "/docs",
  "health": "/health"
}
```

## Tests

```bash
pytest
```
