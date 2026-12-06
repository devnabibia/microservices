# Go Microservices Starter

A small two-service Go application demonstrating service-to-service HTTP communication and JWT-based authentication.

## Architecture

- **User Service** — public API gateway on port `8080`; forwards login and token-verification requests.
- **Auth Service** — private service on port `8081`; checks configured credentials, issues signed JWT access tokens, and verifies them.
- Both services use the Go standard library. No external Go modules are required.

## Run with Docker Compose

1. Copy the sample environment file:

   ```sh
   cp .env.example .env
   ```

   On Windows PowerShell:

   ```powershell
   Copy-Item .env.example .env
   ```

2. Edit `.env`. Use a unique password and a randomly generated JWT secret of at least 32 characters. For example, generate a secret with:

   ```sh
   openssl rand -hex 32
   ```

3. Start the services:

   ```sh
   docker compose up --build
   ```

The User Service is available at `http://localhost:8080`. The Auth Service is intentionally not published to the host; Compose exposes it only on the internal network.

## API

### Health

```http
GET /health
```

Available on both services. The public User Service health endpoint is `http://localhost:8080/health`.

### Login

```http
POST http://localhost:8080/user/login
Content-Type: application/json

{"username":"admin","password":"your-configured-password"}
```

A successful login returns an access token and its UTC expiry time. Access tokens expire after 15 minutes.

### Verify an access token

```http
GET http://localhost:8080/user/verify
Authorization: Bearer <access_token>
```

A valid token returns its subject username. Missing, invalid, and expired tokens return HTTP 401.

## Run locally without Docker

Open two terminals.

Terminal 1:

```sh
cd auth-service
AUTH_USERNAME=admin AUTH_PASSWORD='replace-me' JWT_SECRET='replace-with-at-least-32-random-characters' go run .
```

PowerShell equivalent:

```powershell
cd auth-service
$env:AUTH_USERNAME = "admin"
$env:AUTH_PASSWORD = "replace-me"
$env:JWT_SECRET = "replace-with-at-least-32-random-characters"
go run .
```

Terminal 2:

```sh
cd user-service
AUTH_SERVICE_URL=http://localhost:8081 go run .
```

PowerShell:

```powershell
cd user-service
$env:AUTH_SERVICE_URL = "http://localhost:8081"
go run .
```

## Tests

Run each service's test suite:

```sh
cd auth-service && go test -race -cover ./...
cd ../user-service && go test -race -cover ./...
```

GitHub Actions runs formatting, tests, and builds for both services on pushes and pull requests.

## Current scope and production notes

This is an authentication and service-communication starter, not yet a complete user-management platform. Credentials are configured as one service account through environment variables; there is no registration flow, user database, password hashing, refresh-token rotation, roles, or per-user profile storage yet. Do not use this single-account credential model as a production user store. Deploy behind HTTPS, store secrets in your hosting provider's secret manager, and rotate the JWT secret carefully. The next major step is adding persistent users and hashed passwords with a database and migrations.
