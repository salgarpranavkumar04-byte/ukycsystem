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

### Environment

Copy the template and create the local keyring directory:

```bash
cp .env.example .env          # .env is gitignored
$EDITOR .env                  # set ENV, SECRETS_PATH, BLOB_PATH and POLICY_PATH
mkdir -p ~/.ukyc/secrets ~/.ukyc/blobs ~/.ukyc/policies
chmod 700 ~/.ukyc/secrets
```

The service reads plain environment variables, so source `.env` before running
anything locally. Integration tests skip when `POSTGRES_DSN`, `APP_DSN` or
`VALKEY_ADDR` is unset, which is convenient on a laptop without services and
dangerous anywhere else. So `scripts/verify.sh` and CI run the suites through
`scripts/go-test.sh`, which fails on a skipped test as well as a failed one.

```bash
set -a && source .env && set +a
```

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

### Trust material

The gateway refuses to start with `SECRETS_PATH` set but the keys missing, so
create them once. They are development keys on your own filesystem, which is not
custody: Phase 2 moves them to OpenBao.

```bash
cd services/api-gateway
go run ./cmd/trustctl keyring digest                              # HMAC keys
go run ./cmd/trustctl keyring platform --purpose registry_ops     # signs audit checkpoints
go run ./cmd/trustctl keyring init --institution <institution_id> # one per institution
```

Each institution also needs a policy file in `POLICY_PATH` (see
`internal/domain/policy/testdata/policy-dev.yaml`). Policies are read at start,
so adding an institution means restarting the gateway.

### The trust registry (Phase 1B)

The registry is signed only by a trust-mode signing agent, never by the
gateway, and each institution's keys live in its own institution-mode agent.
`scripts/drills/trust-registry.sh` runs the whole arrangement: the real
binaries as separate processes, a throwaway database and directory. It
registers two banks through their own agents, rotates and compromises keys,
verifies and reconciles everything from outside, then attacks it. Read it for
the exact commands. In outline:

```bash
cd services/api-gateway
go run ./cmd/trustctl pki dev --out ~/.ukyc/pki --agents trust,bank-a    # development mTLS
go run ./cmd/trustctl root init                                          # offline root; prints TRUST_ROOT_PUBKEYS
go run ./cmd/trustctl keyring platform --purpose registry_ops --path <trust agent keyring>
AGENT_MODE=trust ... go run ./cmd/signing-agent                          # see its package comment
go run ./cmd/trustctl root certify --registry <id> --purpose registry_ops --key-id platform/registry_ops/v1 --public-key <b64url> --out cert.json
go run ./cmd/trustctl registry certify --registry <id> --in cert.json    # signed in the trust agent (TRUST_AGENT_URL)
# then the gateway, with TRUST_REGISTRY_ID, TRUST_ROOT_PUBKEYS and TRUST_AGENT_URL set

# an institution: keys in its own agent, every signature made there
go run ./cmd/trustctl agent keygen --name bank-a --path <bank agent keyring>
go run ./cmd/trustctl agent prove-admin ...                              # the admin key's proof, for governance
UKYC_API_KEY=... go run ./cmd/trustctl key register ...                  # proof, co-signature, continuity; also a new admin key
UKYC_API_KEY=... go run ./cmd/trustctl institution suspend ...           # the institution suspends itself, co-signed
go run ./cmd/trustctl registry verify --registry <id>                    # against the pinned root
go run ./cmd/trustctl registry reconcile --registry <id> ...             # an agent's log against the registry
```

### Issuance and verification (Phase 1B)

With `INSTITUTION_AGENTS` naming each bank's agent, the gateway issues a
credential for a VERIFIED onboarding, signed in the bank's own agent and
receipted in the registry. `scripts/drills/issuance.sh` runs it end to end
with the real binaries. Bank A issues; Bank B verifies from outside, reading
nothing but the registry's API; then a planned rotation, a CDD refresh, a
declared compromise and a revocation each change the verdict. Bank B's verifier:

```bash
UKYC_API_KEY=... go run ./cmd/trustctl credential verify --gateway <url> --registry <id> \
  --credential <envelope and receipt, as GET /api/v1/credentials/{id} returns them> --state <file>
```

### The transfer: reuse with the holder in the middle (Phase 1B)

Bank B asks for claims and is told nothing until the holder acts. The holder
opens the platform's own channel with Bank B's code, chooses their credential
with Bank A's, reads the platform's consent text and confirms it, and proves
they are the holder with one capture. Only then does Bank B learn who verified
its customer; the platform then decides on Bank B's policy, authorizes, and
makes a delivery available. `scripts/drills/transfer.sh` runs the whole path
with the real binaries and the platform's own timers, then a presenter who is
not the holder, a revocation between authorization and retrieval, and replays.

A development holder page is served at `/holder/` (ENV=dev only), on the
platform's own origin. What a relier does with what it receives:

```bash
UKYC_API_KEY=... go run ./cmd/trustctl delivery verify --gateway <url> --registry <id> \
  --in <the delivery, as POST /api/v1/credential-transfer-sessions/{id}/delivery:retrieve returns it> \
  --audience <this institution's id>
```

It checks the issuer's signature and receipt against the registry, the
presentation receipt under a certified `presentation_binding` key and
addressed to this institution and this presentation, and that every claim
opens the issuer's own commitment. The platform is trusted for none of it.

### Reuse onboarding and the reliance graph (Phase 1B)

Bank B, having received a delivery, finishes onboarding its customer on it. The
platform's own intake verifies what was delivered as a relier must — the
issuer's signature and receipt against the registry, the presentation receipt's
audience, every claim against its commitment, the purpose — and Bank B's policy
decides. On VERIFIED, Bank B's block becomes ACTIVE and one reliance link is
written in the same transaction, with the presentation it rests on.

What the link is for, and what it is not: Bank B may treat its block as the same
person the credential is about, and receives Bank A's status notices about it.
Bank A is never told that the link exists. `scripts/drills/reuse.sh` runs the
whole of it with the real binaries: the onboarding, the link, Bank A's
revocation arriving as a notice, the holder challenging a link, and the holder
withdrawing the consent it all rested on.

```bash
# Bank B, on a delivery it has collected:
POST /api/v1/verification-sessions        {"subtype":"CLAIMS","transfer_session_id":"..."}
GET  /api/v1/reliance-links?block_id=...  # its own links for its own block
GET  /api/v1/reliance-links/{id}          # one link, its provenance and its history
POST /api/v1/reliance-links/{id}/suspend  # · /reinstate · /revoke, each with a reason
GET  /api/v1/notices                      # what it has been told about its own records

# The holder, on the platform's own channel:
GET  /api/v1/holder/sessions/current/consents   # who received this credential, and the links
POST /api/v1/holder/reliance-challenges         # "this was not me": the link is suspended
```

### KYC change propagation (Phase 1B)

A customer's verified information changes after it has been verified, signed and
relied upon. Bank A records the change on its own customer, re-verifies what it
touches through an ordinary CDD refresh, appends the block's next version and
issues a successor credential that names its predecessor and takes the lineage's
next place. Nothing is rewritten: version 1, the old credential's bytes and
every earlier decision say exactly what they said.

Then the platform — never the issuer — resolves which institutions relied on
what changed, records every dependent it considered with the reason it was or
was not told, and writes one notification per eligible dependent. Bank A learns
nothing: no route, event or audit record in its tenant names or counts a
dependent. The relier reads its inbox in sequence order, collects the successor
if the holder allowed it to, verifies it for itself, applies it to its own
block and says what it did.

```bash
# Bank A, on its own customer:
POST /api/v1/identity-blocks/{id}/changes             {"source":"CUSTOMER_REQUEST","change_type":"NAME_CHANGE","claims":["legal_name"]}
GET  /api/v1/identity-blocks/{id}/changes/{change_id} # the issuer's own states, ending at the hand-off

# Bank B, on what it relied on:
GET  /api/v1/change-notifications?unanswered=true     # its inbox, in the order the changes happened
GET  /api/v1/change-notifications/{id}                # the first read records the delivery
POST /api/v1/change-notifications/{id}/retrieve       # the successor, under the holder's standing permission
POST /api/v1/change-notifications/{id}/acknowledge    {"outcome":"APPLIED","lineage_seq":2}
```

Two authorised channels and no third. When the holder consents to a transfer
they may also grant a standing permission — its own question, on its own page,
off unless they choose it — for the relier to be sent the successor without
being asked again. Without it, retrieval answers `403 UPDATE_CONSENT_REQUIRED`
and the relier asks its customer to present the current credential. Either way
the relier verifies before it applies:

```bash
UKYC_API_KEY=... go run ./cmd/trustctl update verify --gateway <url> --registry <id> \
  --in <the update, as POST /api/v1/change-notifications/{id}/retrieve returns it> \
  --holds <the credential it holds now> --at <the lineage position it stands on>
```

Sequence numbers decide everything and timestamps order nothing: a stale
acknowledgement never lowers what a dependent has applied, and a newer change
supersedes an older notice nobody has answered. The acknowledgement window
closes on its own, unanswered dependents are reported as stale, and a late
acknowledgement is still accepted. `scripts/drills/change.sh` runs the whole of
it with the real binaries — a change, the successor, the notice, the collection,
the verification, the answer, a relier that never answers, and a change nobody
gave permission to deliver.

A link is never deleted. A withdrawn consent or a closed block leaves it
RETENTION_ONLY — kept, relied on by nobody — and the sweeps expire it when its
validity passes and close it when its retention does.

### Running the service and tests

```bash
cd services/api-gateway
go run ./cmd/api-gateway

# With the stand-in providers, for local demonstrations (ENV=dev only).
# Register the stand-in document issuer once, then serve:
go run -tags dev ./cmd/api-gateway-dev seed-standin-issuer
go run -tags dev ./cmd/api-gateway-dev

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
services/api-gateway/
  cmd/api-gateway/        # the service
  cmd/migrate/            # schema migrations (separate binary, schema-owner role)
  internal/kernel/        # ids, and the FSM/audit/outbox kernel as it lands
  internal/db/            # connection pools and the migration runner
  migrations/             # SQL, embedded into the migrate binary
packages/shared-schemas/  # OpenAPI specs and shared contracts
scripts/                  # db-bootstrap.sql, lint-pii.py
deploy/                   # Docker Compose
docs/                     # Phase plans, architecture, ADRs, backlogs
```

## Documentation

- [Phase Status](docs/phase-status.md) — current phase and progress
- [Roadmap](docs/identity-gateway-roadmap.md) — phase-by-phase plan
- [Phase 1 Architecture](docs/phase-1/README.md) — the reusable-KYC core design, ADRs and backlog
- [Known Issues](docs/phase-0/known-issues.md) — tracked deferrals

