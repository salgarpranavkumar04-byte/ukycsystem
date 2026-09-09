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

```bash
# Run locally (requires Postgres + Valkey running)
cd services/api-gateway
go run ./cmd/api-gateway

# Run tests
go test ./...

# Regenerate OpenAPI code (after editing packages/shared-schemas/openapi/ukyc.yaml)
go generate ./...

# Lint (requires golangci-lint installed)
golangci-lint run
```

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
- [Known Issues](docs/phase-0/known-issues.md) — tracked deferrals

