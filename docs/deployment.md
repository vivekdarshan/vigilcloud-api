# Deployment

This is guidance. Nothing here has been deployed yet.

## Database

- Use managed PostgreSQL 17 or later that offers pgvector.
- As an administrator, run `bootstrap/roles.sql` once per cluster, then
  `bootstrap/database.sql` in the new database. Keep passwords in a secret manager.
- Run migrations as `cspm_owner` before releasing new API code, then `seed.py`.
  Set `MIGRATION_DATABASE_URL` for both.
- Require TLS: add `?sslmode=verify-full` to the connection URLs.

## Pooling

SQLAlchemy pools connections in each process. Add PgBouncer when the total gets
close to `max_connections`. Tenant settings last one transaction, so transaction
pooling keeps tenants apart. Two things to handle first, both untested:

- psycopg uses prepared statements: PgBouncer needs 1.21+ with
  `max_prepared_statements` above 0.
- The app sends timeouts as startup `options`, which PgBouncer rejects by default.
  Set them on the roles instead (`ALTER ROLE ... SET statement_timeout`).

## Backups

- Turn on the provider's automated backups and point-in-time recovery.
- Dump as an administrator. Forced Row-Level Security applies to `cspm_owner` too.
- A dump doesn't include roles or permission to connect. After restoring, run
  `GRANT CONNECT ON DATABASE <name> TO cspm_app, cspm_worker`. `local_db.py restore`
  does this.
- Practise a restore regularly, and sign in to the restored copy.

## Application

- Set `ENVIRONMENT=production`, a random `JWT_SECRET`, `CORS_ORIGINS` and
  `PUBLIC_API_URL`.
- Serve everything over HTTPS, with the web app and API on the same site.
- Run the API and worker as separate services with their own database logins, and
  a task role allowed only `sts:AssumeRole`. More workers can run side by side.
- `GET /health` is the API's health check.
