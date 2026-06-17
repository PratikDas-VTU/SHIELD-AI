# SHIELD v1.0 Production Deployment Guide

This document outlines the procedures necessary to transition SHIELD from a local testing environment to a highly-available production deployment.

## 1. Dependencies and Environment
**Python**: 3.10+
**Package Manager**: pip / poetry

Install required packages:
```bash
pip install -r requirements.txt
playwright install chromium
```

### Essential Environment Variables
- `SHIELD_FUSION_MODE`: `shadow` (default) or `active`.
- `SHIELD_QUEUE_BACKEND`: `redis` (Production) or `sqlite` (Local).
- `SHIELD_JWT_SECRET`: Secret key for signing Auth tokens.
- `SHIELD_API_KEY`: Ingestion key utilized by the MTA (e.g. Postfix).
- `SHIELD_DETONATION_WORKERS`: Integer defining the concurrent Playwright contexts (default: 4).
- `DATABASE_URL`: SQLAlchemy connection string (e.g., `postgresql://user:pass@host/db`).

## 2. Infrastructure Setup

### A. PostgreSQL Setup
SQLite is provided for rapid development. Production requires PostgreSQL to support concurrent writes from the Detonation Workers and Gateway.
1. Provision a PostgreSQL instance.
2. Export `DATABASE_URL`.
3. The SQLAlchemy models will auto-generate the schema on boot (or run Alembic migrations if implemented).

### B. Redis Queue Backend
1. Provision a highly available Redis cluster.
2. Export `SHIELD_QUEUE_BACKEND=redis`.
3. Provide the connection string: `REDIS_URL=redis://<host>:6379`.
This ensures detonation jobs survive Gateway restarts and can be horizontally scaled across multiple machines.

## 3. Security & Authentication Setup
- **MTA Configuration**: The Mail Transfer Agent must inject the `X-API-Key` header into the webhook targeting `/api/v1/analyze/eml`.
- **SOC Analyst Access**: Analysts must authenticate via `/api/v1/auth/login` to retrieve a JWT. This JWT must be placed in the `Authorization: Bearer <token>` header for endpoints like `/api/v1/verdicts` or `/api/v1/feedback`.

## 4. Operational Procedures

### Starting the Gateway
Run the FastAPI application via Uvicorn. In production, use multiple workers and a process manager like `supervisord` or Docker.
```bash
uvicorn src.shield.api.shadow_gateway:app --host 0.0.0.1 --port 8000 --workers 4
```

### Monitoring
Monitor the `/api/v1/health` endpoint. Ensure that the `detonation_queue_depth` does not grow unbounded. If the depth continuously rises, scale up the `SHIELD_DETONATION_WORKERS` variable.

### Geographic Baselining
Ensure the MaxMind GeoLite2 City database is placed at `data/GeoLite2-City.mmdb` for the BIE (Brand & Intent Engine) to identify geographical anomalies correctly.
