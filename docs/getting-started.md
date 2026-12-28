# Getting started

VigilCloud is cloud security posture management: connect a cloud account with
read-only access, discover its resources, and find security misconfigurations.

| Repository | What it is |
|---|---|
| [vigilcloud-database](https://github.com/vivekdarshan/vigilcloud-database) | PostgreSQL schema, migrations, seed data, backups |
| [vigilcloud-api](https://github.com/vivekdarshan/vigilcloud-api) | FastAPI backend, AWS connector, scan worker |
| [vigilcloud-frontend](https://github.com/vivekdarshan/vigilcloud-frontend) | Next.js web application |

## Get the code

The three folders must sit side by side, with these names:

```powershell
git clone https://github.com/vivekdarshan/vigilcloud-database.git
git clone https://github.com/vivekdarshan/vigilcloud-api.git
git clone https://github.com/vivekdarshan/vigilcloud-frontend.git
```

## Run it locally

You need [uv](https://docs.astral.sh/uv/), Node.js and pnpm. Everything else,
including PostgreSQL with pgvector, is installed by the commands below.

First time:

```powershell
cd vigilcloud-database; uv sync; uv run python scripts/local_db.py setup
cd ../vigilcloud-api; uv sync
cd ../vigilcloud-frontend; pnpm install
```

Setup generates passwords and writes the `.env` files. After a reboot, use
`local_db.py start` instead of `setup`.

Then, each in its own terminal:

```powershell
cd vigilcloud-api; uv run uvicorn app.main:app --reload --port 8000
cd vigilcloud-api; uv run python -m app.worker.main
cd vigilcloud-frontend; pnpm dev
```

Open <http://localhost:3000> and create an organisation. Use `localhost`, not
`127.0.0.1`: the sign-in cookie needs the web app and API on the same site.

To connect a real AWS account, see "Connecting AWS" in the
[API README](../README.md#connecting-aws).
