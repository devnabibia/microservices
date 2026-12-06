# Operations runbook

This document covers local operation and the checks required before a production deployment. The repository contains backend services only; a frontend reset-password page and a production SMTP provider must be supplied separately.

## Service topology

| Component | Compose service | Internal port | Published port |
|---|---|---:|---:|
| Public API gateway | `user-service` | 8080 | 8080 |
| Authentication API | `auth-service` | 8081 | Private |
| PostgreSQL | `database` | 5432 | Private |
| Redis | `redis` | 6379 | Private |

The User Service is the only HTTP service published by the default Compose configuration. PostgreSQL and the Auth Service remain on the private Compose network.

## Initial setup

1. Copy `.env.example` to `.env`.
2. Generate strong, unique secrets:

   ```sh
   openssl rand -hex 24  # POSTGRES_PASSWORD
   openssl rand -hex 32  # JWT_SECRET
   openssl rand -hex 32  # OUTBOX_ENCRYPTION_KEY
   openssl rand -hex 32  # METRICS_TOKEN (optional)
   ```

3. Set `POSTGRES_PASSWORD` and a `JWT_SECRET` of at least 32 characters.
4. To enable verification and reset emails, configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`, `OUTBOX_ENCRYPTION_KEY`, and `APP_PUBLIC_URL`.
5. Use HTTPS for `APP_PUBLIC_URL` outside local development. SMTP delivery requires STARTTLS.
6. Keep `REDIS_URL=redis://redis:6379/0` for Docker Compose, or set it to a private managed Redis endpoint (prefer `rediss://` with TLS) for a remote deployment.
7. Start the stack:

   ```sh
   docker compose up -d --build
   ```

On Windows PowerShell, use `Copy-Item .env.example .env` to create the environment file.

## Health and diagnostics

- `GET /health/live` indicates that the process is alive.
- `GET /health/ready` checks required dependencies.
- `GET /health` is a compatibility alias for readiness.
- `GET /metrics` is available only when `METRICS_TOKEN` is configured and a valid bearer token is supplied.

Check service logs:

```sh
docker compose logs --tail=200 user-service auth-service database
docker compose ps
```

Every gateway request receives an `X-Request-ID`. Include this value when correlating a client report with service logs.

## Administrator bootstrap

Public registration always creates a regular user. To create the first administrator, register the account normally and promote it through a trusted database administration session:

```sql
UPDATE users SET role = 'admin', updated_at = NOW()
WHERE email = lower('admin@example.com');
```

Use the exact registered email. Never expose database credentials or create an unauthenticated role-promotion endpoint. The first administrator should enable MFA at the ingress/identity layer if one is added to the deployment.

## Database changes

The Auth Service applies embedded SQL migrations at startup and records them in `schema_migrations`. A PostgreSQL advisory transaction lock serializes migration application across replicas.

- Never edit a migration that has already been applied to a shared environment.
- Add a new, incremented migration file for every schema change.
- Back up the database before applying a release with new migrations.
- Test upgrades against a recent copy of the production schema first.
- Preserve the database volume during ordinary container upgrades; do not use `docker compose down -v` outside disposable development/CI environments.

## Email delivery

Email verification and password-reset requests are placed in a PostgreSQL outbox. The one-time token is encrypted in the outbox using AES-256-GCM; the account-token table stores only its SHA-256 hash. The worker retries delivery with backoff and dead-letters jobs after ten failed attempts.

If registration returns `verification_email_queued: false`, check that SMTP and `OUTBOX_ENCRYPTION_KEY` are configured, then inspect Auth Service logs. The SMTP server must support STARTTLS. Keep the outbox encryption key backed up separately from the database; losing it makes pending encrypted email payloads unreadable. Do not rotate this key while jobs encrypted with the old key remain pending.

The frontend must implement `/reset-password?token=...` and submit the token and new password to `POST /user/password-reset/confirm`.

## Backup and restore

Use the repository scripts:

- Bash: `bash scripts/backup-db.sh`
- Bash restore: `CONFIRM_RESTORE=YES bash scripts/restore-db.sh <backup-file>`
- PowerShell: `./scripts/backup-db.ps1`
- PowerShell restore: set `$env:CONFIRM_RESTORE = "YES"`, then run `./scripts/restore-db.ps1 -BackupFile <backup-file>`

GPG encryption is required by default. Configure `BACKUP_ENCRYPTION_RECIPIENT` on the host that creates backups. `REQUIRE_ENCRYPTION=0` is only for disposable local development. Copy encrypted backups off-host and keep the decryption key separately. Verify checksums and test restoration on an isolated environment regularly.

A restore is destructive. It requires an explicit confirmation variable, stops both application services, restores in one PostgreSQL transaction, and restarts services only after a successful restore.

## Scaling and known limits

- The Auth Service connection pool is configurable with `DB_MAX_CONNS`, `DB_MIN_CONNS`, `DB_MAX_CONN_LIFETIME`, and `DB_MAX_CONN_IDLE_TIME`. Set per-replica pool limits against the total PostgreSQL connection budget.
- Route-specific rate limits are enforced at the gateway. Configure `REDIS_URL` to use the shared Redis-backed limiter across User Service replicas; Compose does this by default. If Redis is unavailable, the gateway fails closed with HTTP `503` and readiness fails, while liveness remains available. Leaving `REDIS_URL` blank selects the process-local development fallback, which is not shared across replicas. Use a private, authenticated Redis service with TLS in production.
- The email outbox uses `FOR UPDATE SKIP LOCKED`, so multiple Auth Service replicas can claim different jobs. SMTP delivery is at-least-once; a crash after SMTP acceptance but before recording success may produce a duplicate email.
- Audit events are retained indefinitely by default. Define a retention policy that meets applicable legal and compliance requirements before deleting them.
- TLS termination, firewall rules, secret storage/rotation, and external monitoring must be configured at the deployment platform or ingress layer.

## Release checklist

- [ ] Required secrets are generated, unique, stored outside source control, and available to the deployment.
- [ ] Public ingress uses HTTPS; PostgreSQL and Auth Service are not publicly exposed.
- [ ] SMTP STARTTLS works and the outbox encryption key is safely backed up.
- [ ] The first administrator is promoted through a trusted database connection.
- [ ] Database backup and a test restore have both succeeded.
- [ ] New migrations have been tested against a copy of the current database.
- [ ] CI formatting, race-enabled tests, `go vet`, builds, container builds, Compose smoke tests, and vulnerability scans pass.
- [ ] Metrics and request-ID correlation are configured and monitored.
- [ ] Rate limiting is shared before deploying multiple public gateway replicas.
- [ ] Frontend verification/reset routes are implemented and tested.
- [ ] No merge or deployment is performed until the release owner explicitly approves it.
