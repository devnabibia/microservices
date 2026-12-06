# Go Microservices Starter

A two-service Go backend with PostgreSQL-backed user accounts, password hashing, JWT access tokens, and rotating refresh tokens.

## Architecture

- **User Service** — public API gateway on port `8080`.
- **Auth Service** — private authentication service on port `8081`.
- **PostgreSQL 16** — stores user accounts and hashed refresh-token records.
- The Auth Service uses pgx for PostgreSQL access; both services use Go's standard HTTP library.

## Run with Docker Compose

1. Copy the environment template:

   ```powershell
   Copy-Item .env.example .env
   ```

   Or on Linux/macOS: `cp .env.example .env`.

2. Edit `.env` and set strong, unique values. Use hexadecimal secrets so the database password is safe inside the PostgreSQL connection URL. Generate both values with:

   ```sh
   openssl rand -hex 24  # POSTGRES_PASSWORD
   openssl rand -hex 32  # JWT_SECRET
   ```

3. Start the stack:

   ```sh
   docker compose up --build
   ```

The public API is available at `http://localhost:8080`. PostgreSQL and the Auth Service are not published to the host.

## API

The complete endpoint contract is maintained in [`docs/openapi.yaml`](docs/openapi.yaml) (OpenAPI 3.1). You can import it into Postman, Insomnia, or an OpenAPI-compatible API client.

All endpoints below are served by the User Service.

### Health and readiness

- `GET /health/live` — process liveness only; it does not require dependencies to be available.
- `GET /health/ready` — readiness; the Auth Service checks PostgreSQL, while the User Service checks the Auth Service readiness endpoint.
- `GET /health` — compatibility alias for readiness.

Use liveness for container restart decisions and readiness for load-balancer traffic admission. A dependency outage should make readiness fail without causing an otherwise healthy process to be restarted.

### Register

```http
POST /user/register
Content-Type: application/json

{"name":"Dennis","email":"dennis@example.com","password":"a-long-password"}
```

Passwords must contain 10–128 characters. Email addresses must be valid and unique. New accounts receive the `user` role; clients cannot assign their own roles.

### Login

```http
POST /user/login
Content-Type: application/json

{"email":"dennis@example.com","password":"a-long-password"}
```

New accounts must verify their email before signing in. After verification, login returns a 15-minute access token, a 30-day refresh token, and the user's profile.

### Current profile

```http
GET /user/me
Authorization: Bearer <access_token>
```

### Refresh session

```http
POST /user/refresh
Content-Type: application/json

{"refresh_token":"<refresh_token>"}
```

Refresh tokens are single-use and rotated atomically. Save the replacement token and discard the previous one.

### Logout

```http
POST /user/logout
Content-Type: application/json

{"refresh_token":"<current_refresh_token>"}
```

Logout revokes the supplied refresh token. Access tokens remain valid until their short expiry (15 minutes).

### Verify access token

```http
GET /user/verify
Authorization: Bearer <access_token>
```

### Change password

Authenticated users can change their password by supplying their current password and a new password (10–128 characters):

```http
POST /user/password/change
Authorization: Bearer <access_token>
Content-Type: application/json

{"current_password":"old-long-password","new_password":"new-long-password"}
```

The current password is verified before the change. The password update and revocation of all refresh sessions happen in one database transaction. Existing short-lived access tokens remain valid until their 15-minute expiry; clients should sign in again to establish a new refresh session. The endpoint has a dedicated gateway rate limit.

### Manage signed-in sessions

List the active refresh-token sessions belonging to the authenticated account. The response exposes only session IDs and timestamps, never refresh tokens or token hashes.

```http
GET /user/sessions
Authorization: Bearer <access_token>
```

Revoke one of your own sessions:

```http
DELETE /user/sessions/{session_id}
Authorization: Bearer <access_token>
```

Revoke every active session on the account (including the session used to make the request):

```http
POST /user/sessions/revoke-all
Authorization: Bearer <access_token>
```

After revoking all sessions, sign in again on devices you still use. Session IDs are scoped to the authenticated user; another account cannot revoke or inspect them.

## Administrator user management

Public registration always creates an active `user` account. It never accepts a role or account status from the caller.

The Auth Service exposes these administrator-only endpoints through the User Service gateway:

- `GET /admin/users?limit=50&offset=0` — list accounts (maximum page size 100).
- `GET /admin/audit-events?limit=50&offset=0` — view recent security and administrator events (maximum page size 100).
- `PATCH /admin/users/{id}/role` with `{"role":"admin"}` or `{"role":"user"}` — change a role.
- `PATCH /admin/users/{id}/status` with `{"active":false}` or `{"active":true}` — disable or reactivate an account.

Send an access token in the `Authorization: Bearer <access_token>` header. The Auth Service loads the current account role and status from PostgreSQL for every administrator request; role values in client requests or JWT claims are not trusted. Registration, successful/failed login, refresh rotation, and administrator role/status changes are recorded in PostgreSQL audit events. Audit records contain user IDs and action names, never passwords or raw tokens. Ordinary users receive HTTP `403`; missing, expired, or disabled accounts receive HTTP `401`. An administrator cannot remove their own administrator role or deactivate their own account through these endpoints.

### Initial administrator bootstrap

For a fresh deployment, register the intended administrator normally, then promote that account once using a trusted database administrator connection. For example, from the PostgreSQL container:

```sql
UPDATE users SET role = 'admin', updated_at = NOW()
WHERE email = lower('admin@example.com');
```

Replace the email with the exact account you registered. Run this only through a trusted database administration channel; never expose database credentials or an unauthenticated role-promotion endpoint.

Disabling an account blocks future logins, refresh-token rotation, profile lookups, token verification, and administrator access. Existing access tokens are rejected on the next database-backed verification or protected request.

## Tests

```sh
cd auth-service && go test -race -cover ./...
cd ../user-service && go test -race -cover ./...
```

GitHub Actions checks formatting, tests, and builds for both services.

## Request rate limiting

The public User Service gateway applies token-bucket limits per socket peer IP and route class. When `REDIS_URL` is configured, an atomic Redis Lua script stores shared buckets so limits apply consistently across gateway replicas. Docker Compose starts Redis and configures the gateway to use it by default. If `REDIS_URL` is empty, the service falls back to a process-local limiter for lightweight development:

| Route class | Burst | Refill |
|---|---:|---:|
| Login | 10 | 0.2 requests/second |
| Registration | 5 | 0.05 requests/second |
| Verification resend and password-reset request | 3 | 0.05 requests/second |
| Password-reset confirmation | 5 | 0.1 requests/second |
| Refresh | 20 | 0.5 requests/second |
| Administrator routes | 30 | 1 request/second |
| Other routes | 60 | 5 requests/second |

Requests over a limit receive HTTP `429` with a `Retry-After` header. The limiter bounds each route-class client table and periodically removes idle entries. It uses the socket peer address and deliberately does not trust client-supplied `X-Forwarded-For` headers. The Auth Service is private behind the User Service gateway and does not apply a second per-IP limiter, which would otherwise treat all gateway traffic as one client.

With Redis configured, route buckets are shared across replicas and use Redis server time to avoid application-host clock skew. If Redis becomes unavailable, the gateway fails closed with HTTP `503` and readiness fails rather than silently disabling abuse protection. The local fallback is process-local and resets when a process restarts. The limiter uses the socket peer address and deliberately ignores caller-supplied `X-Forwarded-For`; when deploying behind a reverse proxy, enforce client-aware rate limits at the trusted ingress or add an explicit trusted-proxy policy rather than blindly trusting forwarded headers.

## Security and production notes

Passwords are stored with salted PBKDF2-HMAC-SHA256 (310,000 iterations). Refresh tokens are random, stored only as SHA-256 hashes, and rotated transactionally. JWT signing uses HS256 and requires a secret of at least 32 characters.

Before production use, add TLS at ingress, shared rate limiting across replicas, route-specific login throttling, automated database backups, secret rotation, and versioned database migrations. Configure and test SMTP delivery, verify the public HTTPS origin, and implement the frontend password-reset page before enabling account recovery for real users. Database schema changes are applied from embedded, versioned SQL migrations at startup. Migration history is stored in `schema_migrations`, and a PostgreSQL advisory lock prevents concurrent service replicas from applying the same migration simultaneously. Back up the database before applying new migration versions. Role assignment is not exposed through public registration.

## Email verification and password recovery

Registration creates an unverified account. When SMTP is configured, the service sends a single-use verification link that expires after 24 hours. The link calls `GET /user/verify-email?token=<verification_token>`. Request another message with `POST /user/verify-email/resend` and JSON body `{"email":"dennis@example.com"}`. The resend endpoint returns a generic response to avoid disclosing whether an account exists.

Request a password reset with `POST /user/password-reset/request` and JSON body `{"email":"dennis@example.com"}`. The email links to the frontend route `/reset-password?token=...`; the frontend must collect the new password and submit `POST /user/password-reset/confirm` with `{"token":"<reset_token>","password":"a-new-long-password"}`. Reset tokens expire after one hour and are single-use. Passwords must contain 10–128 characters. A successful reset revokes all refresh sessions; the user must sign in again. Reset-request responses do not disclose whether an account exists.

### SMTP configuration

Set these variables in `.env` to enable delivery: `SMTP_HOST`, `SMTP_PORT` (defaults to 587), `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`, `APP_PUBLIC_URL`, and `OUTBOX_ENCRYPTION_KEY`. The public URL should be the User Service/frontend origin used in links (for local development, `http://localhost:8080`). SMTP credentials and the outbox encryption key must be kept out of source control. Generate the encryption key with `openssl rand -hex 32`; it must be 64 hexadecimal characters. The key encrypts one-time verification and reset tokens while they wait in the database outbox. Back it up securely: losing it makes queued messages unreadable. SMTP connections have a 10-second network deadline and require STARTTLS for every message; delivery is refused if the server does not support it. Use a provider/relay that supports STARTTLS. The public URL must use HTTPS, except for localhost/127.0.0.1 during development. Without SMTP configuration, accounts are still created but remain unverified; email delivery and password reset messages cannot be sent. Configure SMTP before inviting real users. The frontend must implement the `/reset-password` page.

## HTTP security headers

Both services send `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a restrictive `Permissions-Policy`, and an API-focused `Content-Security-Policy`. Responses containing authentication or account data are marked `Cache-Control: no-store`. The no-referrer policy prevents verification and reset tokens in query strings from being sent as referrer data to other origins.


### Durable email delivery

Verification and password-reset emails are written to PostgreSQL's `email_outbox` in the same transaction that creates the corresponding one-time token. The token is stored in the outbox only as AES-256-GCM encrypted data; the account-token table continues to store only its SHA-256 hash. A background worker claims jobs with PostgreSQL `FOR UPDATE SKIP LOCKED`, sends them over STARTTLS, and retries temporary failures with exponential backoff. Jobs are marked dead after 10 failed attempts. Delivery is at-least-once: a process crash after the SMTP server accepts a message but before the database records success can cause a duplicate email. Resend requests create a new token and invalidate the previous token.


## Graceful shutdown

Both HTTP services handle `SIGINT` and `SIGTERM`, stop accepting new requests, and allow active requests to finish within a 15-second shutdown window. The Auth Service then cancels and waits for its email outbox worker before closing the PostgreSQL pool. An in-flight SMTP attempt is bounded by the mailer's 10-second network deadline; unfinished outbox jobs remain claimable after their lease expires.


## Metrics and request correlation

The User Service records Prometheus text-format request counters and latency histograms with bounded labels (HTTP method and status). Enable `GET /metrics` by setting a strong `METRICS_TOKEN` in `.env`; scrape it with an `Authorization: Bearer <METRICS_TOKEN>` header. When the token is unset, the endpoint returns `404` rather than exposing operational data publicly.

The gateway generates or validates an `X-Request-ID` for each request, returns it to the caller, and forwards it to the private Auth Service. The Auth Service preserves the same ID in its response. Request IDs are limited to safe ASCII characters and 64 characters to prevent header injection. Do not use request IDs as authentication credentials.


## Continuous integration and dependency security

Pull requests and feature-branch pushes run formatting checks, race-enabled tests, `go vet`, builds, and container-image builds for both services. A Docker Compose end-to-end smoke test starts PostgreSQL and both services, checks liveness/readiness, verifies that unverified accounts cannot log in, then exercises login, refresh-token rotation, individual session revocation, password change, revoke-all, and logout through the public gateway. A separate scheduled and pull-request vulnerability workflow runs `govulncheck` for both Go modules. Dependabot checks Go modules and GitHub Actions weekly.


## PostgreSQL connection pool

The Auth Service validates and applies these optional environment settings at startup:

- `DB_MAX_CONNS` — maximum open connections (default `10`).
- `DB_MIN_CONNS` — minimum retained connections (default `1`; `0` is allowed).
- `DB_MAX_CONN_LIFETIME` — maximum connection lifetime (default `1h`).
- `DB_MAX_CONN_IDLE_TIME` — maximum idle connection lifetime (default `15m`).

Invalid values or a minimum larger than the maximum prevent startup rather than silently using unsafe defaults. When scaling replicas, size the per-instance maximum against PostgreSQL's total connection budget.


## Database maintenance and retention

The Auth Service runs a cleanup pass at startup and every 24 hours. It removes expired account-verification/password-reset tokens, expired or long-revoked refresh tokens, and successfully delivered or dead-lettered email jobs after 30 days. Audit events are retained; configure an explicit compliance retention policy before adding automated audit deletion. Pending email jobs are never sent after their associated one-time token expires; cleanup dead-letters those jobs and erases their encrypted payloads. The cleanup uses database indexes on expiry and terminal outbox timestamps.


## Database schema migrations

SQL migrations live in `auth-service/migrations/` and use a zero-padded version prefix, for example `0001_initial_schema.sql`. The Auth Service embeds these files in its binary and applies unapplied versions transactionally during startup. Applied versions and timestamps are recorded in `schema_migrations`; a transaction-scoped PostgreSQL advisory lock serializes migration startup across replicas. Never edit a migration that has already been applied in a shared environment—add a new numbered migration instead. Back up production data before deploying schema changes and test upgrades against a copy of the current schema.


## Database backup and restore

The repository includes Bash and Windows PowerShell scripts:

- Bash backup: `bash scripts/backup-db.sh`
- Bash restore: `CONFIRM_RESTORE=YES bash scripts/restore-db.sh <backup-file>`
- PowerShell backup: `./scripts/backup-db.ps1`
- PowerShell restore: set `$env:CONFIRM_RESTORE = "YES"`, then run `./scripts/restore-db.ps1 -BackupFile <backup-file>`

Backups use PostgreSQL's custom dump format and include a SHA-256 checksum sidecar. By default, scripts require GPG public-key encryption through `BACKUP_ENCRYPTION_RECIPIENT`; import and trust the recipient public key on the machine creating backups. For local development only, set `REQUIRE_ENCRYPTION=0` to create an unencrypted dump. Keep backups outside source control and store copies off the machine hosting PostgreSQL.

Restore is destructive: it stops the application services, restores the database with `pg_restore --clean` in a single transaction, and starts the services again after a successful restore. It requires the explicit `CONFIRM_RESTORE=YES` acknowledgement. Test restores against a separate environment regularly; a backup is not proven usable until restoration has been verified. Keep the GPG private key and database encryption secrets in a separate secure location. These scripts assume the default Compose service names and database name/user (`database`, `microservices`).


## Operations runbook

See [docs/OPERATIONS.md](docs/OPERATIONS.md) for startup, health checks, administrator bootstrap, database migrations, email delivery, backup/restore, scaling limitations, and the production release checklist.
