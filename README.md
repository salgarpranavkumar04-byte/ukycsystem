# uKYC

uKYC is a phased identity gateway handling KYC verification, scoring, and policy decisions.

## Prerequisites

- [Go 1.24+](https://go.dev/dl/)
- [Docker](https://docs.docker.com/get-docker/) & Docker Compose

## Quickstart

```bash
# 1. Clone and set up environment
cp .env.example .env

# 2. Start the full stack (Postgres, Valkey, api-gateway)
docker compose -f deploy/docker-compose.yml up --build

# 3. Verify it's running
curl http://localhost:8080/healthz
```

The health endpoint returns `200 OK` when all dependencies are healthy, or `503` naming
the specific failing dependency.

## Development

### Local services

Two options. Docker Compose matches CI exactly; native Homebrew services are
lighter and are what the integration tests run against during development.

```bash
# Option A — Docker Compose (matches CI: PostgreSQL 18, Valkey 9)
docker compose -f deploy/docker-compose.yml up -d postgres valkey

# Option B — native Homebrew services
brew install postgresql@18 redis          # Redis is wire-compatible for our use
brew services start postgresql@18
brew services start redis

# One-time database setup for option B
createdb ukyc
psql -d postgres -f scripts/db-bootstrap.sql    # creates the four uKYC roles
```

Compose runs the bootstrap automatically on first start. Either way you end up
with four roles: `ukyc_migrator` owns the schema, `ukyc_app` is the service's
runtime identity (no DDL, no deletes), and `ukyc_verifier` / `ukyc_audit_reader`
are read-only roles used from Phase 1B.

### Migrations

The service never migrates on start-up, because a process that can change the
schema on every restart can change it unintentionally. Migrations are a separate
command that connects as the schema owner:

```bash
cd services/api-gateway
go run ./cmd/migrate up        # apply pending migrations
go run ./cmd/migrate version   # current version, and whether it is dirty
go run ./cmd/migrate steps -n -1
go run ./cmd/migrate down      # roll everything back; destroys data
```

### Running the service and tests

Integration tests skip when `POSTGRES_DSN` or `VALKEY_ADDR` is unset, so export
them before running the suite or the coverage is silently narrower than it looks.

```bash
export PORT=8080
export POSTGRES_DSN="postgres://ukyc:ukyc_dev@localhost:5432/ukyc?sslmode=disable"
export VALKEY_ADDR="localhost:6379"
export LOG_LEVEL=info
export SECRETS_PATH=/tmp/ukyc-secrets

cd services/api-gateway
go run ./cmd/api-gateway

# Run tests (integration tests need the env vars above)
go test -race -count=1 ./...

# Regenerate OpenAPI code (after editing packages/shared-schemas/openapi/ukyc.yaml)
go generate ./...

# Lint
golangci-lint run          # go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest

# PII lint (audit/event surfaces and sensitive-package logging)
python3 ../../scripts/lint-pii.py
```

CI runs all of the above plus a check that `generated/` is not stale and that
every file is gofmt-clean.

## Project Structure

```
services/api-gateway/     # Main Go service
packages/shared-schemas/  # OpenAPI specs and shared contracts
deploy/                   # Docker Compose and deployment configs
docs/                     # Phase plans, architecture, backlogs
```

## Documentation

- [Phase Status](docs/phase-status.md) — current phase and progress
- [Roadmap](docs/identity-gateway-roadmap.md) — phase-by-phase plan
- [Phase 1 Architecture](docs/phase-1/README.md) — the reusable-KYC core design, ADRs and backlog
- [Known Issues](docs/phase-0/known-issues.md) — tracked deferrals

