# vigilcloud-api

FastAPI backend and scan worker for VigilCloud, a cloud security posture
management product.

[Getting started](docs/getting-started.md) · [Architecture](docs/architecture.md) · [Deployment](docs/deployment.md) · [Roadmap](docs/roadmap.md)

Set up the database project first.

```
app/core/         database sessions, security, errors, audit
app/modules/      one package per area, matching the database schemas
app/connectors/   cloud providers behind one interface; AWS is implemented
app/scanning/     scan engine and rules
app/worker/       runs queued scans and queues daily ones
tests/            real PostgreSQL, with AWS simulated by moto
```

```powershell
uv run uvicorn app.main:app --reload --port 8000
uv run python -m app.worker.main
uv run pytest -n 3 -q
uv run ruff check .
```

API documentation is at <http://localhost:8000/docs> in development.

## After changing...

- **an endpoint:** `uv run python -m scripts.export_openapi`, then `pnpm api:types` in the frontend
- **a rule:** `uv run python -m scripts.export_policies`, then `local_db.py migrate` in the database project

## Connecting AWS

Connecting is off until the platform has its own AWS identity:

1. Set `AWS_PRINCIPAL_ACCOUNT_ID` in `.env` to the 12-digit account VigilCloud runs from.
2. Give the API and worker credentials for that account through the standard AWS
   chain, such as `aws sso login` with `AWS_PROFILE`, or a task role in production.
   They only need `sts:AssumeRole`. Never put keys in `.env`.
3. Restart both, then follow the wizard at **Cloud accounts → Connect account**.

Customers create a read-only role that trusts that account and requires an
external ID. No customer keys are stored.

## Adding a provider

Implement the `CloudConnector` protocol in `app/connectors/base.py`, map its
resources in `normalization.py`, and add it to `registry.py`.
