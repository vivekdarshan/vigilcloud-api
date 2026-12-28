# Architecture

```
Browser ── Next.js
   │
   └────── FastAPI ──┐
                     ├── PostgreSQL (cspm_db)
           Worker ───┘
              │
              └── customer AWS accounts (read-only role, external ID)
```

## How a scan works

1. The API, or the worker's daily schedule, queues a row in `operations`.
2. A worker claims it with a lease. If the worker dies, another takes over.
3. The connector assumes the customer's role and lists resources.
4. Resources are normalized (`storage.bucket`, `compute.instance`, ...) and saved.
   A configuration snapshot is stored only when something changed.
5. Rules run on the normalized data and open or resolve findings.

If part of an account can't be read, the scan is "partly completed", and what
couldn't be read is not treated as deleted or safe.

## Decisions

- **Isolation in the database.** Row-Level Security filters every query, so a
  forgotten `WHERE` in the API can't leak another customer's data.
- **PostgreSQL as the job queue.** One less service to run. Revisit if scans
  outgrow it.
- **Rules in Python, catalogue in the database.** Rules are tested code. Their
  titles, severity and versions are exported and seeded.
- **AI explains, rules decide.** Findings must always come from deterministic
  checks. The planned copilot must read through the same tenant-limited database
  session as the user asking.
