# uKYC — Phase 0: Foundations
## Requirements & Architecture — DRAFT v1 (pending your review)

**Phase:** 0 — Foundations
**Status:** DRAFT — awaiting Architecture Review before Backlog Creation
**Depends on:** nothing (first phase)
**Unlocks:** Phase 1 — Core Walking Skeleton

---

## 1. Phase 0 Objective

Stand up the minimum working skeleton that every later phase builds on: a running Go service,
talking to a real Postgres and Valkey, with an OpenAPI contract as the source of truth, a CI
quality gate, and a reproducible local dev environment. **No business/domain logic yet** —
no verification, no scoring, no credentials. Those are Phase 1.

This is infrastructure plumbing, which is why it can proceed without the full functional spec:
nothing here depends on §-numbered domain requirements.

---

## 2. In Scope

- Monorepo scaffold with a Go workspace (`go.work`) sized for future services (Phase 3 adds
  `ml-inference-gateway` as a second module — the workspace shape anticipates that without
  building it now)
- `api-gateway` service: boots, serves a health-check endpoint, connects to Postgres + Valkey
- Config loading from environment variables (typed wrapper, no Viper)
- Structured JSON logging to stdout, with a PII-scrubbing wrapper **interface** established now
  (the field-stripping logic itself can stay trivial until Phase 2, but the boundary exists from
  day one so nothing ever logs raw PII even before the full observability stack lands)
- Postgres 18.x connection via `pgx` v5 + `golang-migrate` migration tooling (schema: empty/placeholder
  migration only — first real tables arrive in Phase 1)
- Valkey 9.x connection via `redis/go-redis` (wire-compatible) — connectivity only, no real cache
  usage yet
- OpenAPI 3.1 skeleton (`/packages/shared-schemas/openapi`) describing the health endpoint,
  wired through `oapi-codegen` so the codegen pipeline itself is proven before real endpoints exist
- **Shared-schemas v0** — contract-only (no persistence, no business logic) OpenAPI 3.1
  `components.schemas` definitions for the six core entities named in the cloud/production plan:
  `VerificationSession`, `Evidence`, `Feature`, `ScoreResult`, `PolicyDecision`, `AuditEvent`.
  These are shapes only — Phase 1 gives them real Postgres tables, a state machine, and a scoring
  engine. Phase 0 just fixes the contract so Phase 1 builds against something stable.
- CI pipeline: `golangci-lint` (non-negotiable from Phase 0 per your tech stack doc), `go vet`, `go test`
- Docker Compose local dev environment: Postgres + Valkey + api-gateway
- A secrets **path** placeholder for OpenBao (e.g. a config key that points at where a secret would
  come from) — no real OpenBao integration, no real secret fetched. This satisfies your tech-stack
  doc's "Phase 0 (path only)" note without pulling KMS integration into Foundations.

## 3. Explicitly Out of Scope (per your rule #5 / #12)

Not built, not stubbed beyond a bare interface, not "because we'll need it later":

- Any verification, scoring, or credential logic (Phase 1)
- WebAuthn, HPKE document-package crypto, any real cryptography (Phase 2)
- gRPC/Protobuf (Phase 3 — no second internal service exists yet to justify it)
- ML platform, Python services (Phase 3)
- SoftHSM2 mock, mock ecosystem (Phase 4)
- Trust Mesh, ledger, threshold signing, BBS+ (Phase 5)
- Kubernetes, real OpenTofu usage, Triton, service mesh (Phase 6)
- Real OpenBao integration, `govulncheck` in CI (both explicitly Phase 2 per your tech stack doc)
- OpenTelemetry / Grafana stack (Phase 2 light, Phase 6 full — Phase 1 tech-stack note says
  stdout JSON logs + `pprof` are enough until there's a second service worth correlating traces across)

## 4. Non-Functional Requirements

- Any developer can clone the repo and be running locally (`docker compose up`) with no manual
  setup beyond installing Docker and Go
- `golangci-lint` failing blocks CI — no merge with lint errors
- No secret or credential ever committed or hardcoded; config is env-var only
- No PII-shaped field (name, DOB, document number, etc.) can reach a log line unscrubbed, even
  though no such field exists yet in Phase 0 — the wrapper exists so Phase 1 can't accidentally
  skip it
- OpenAPI spec is the source of truth: generated Go interfaces are checked into a clearly marked
  `generated/` path and never hand-edited

---

## 5. Architecture

### 5.1 Repository Layout

```
ukyc/
├── go.work
├── services/
│   └── api-gateway/
│       ├── cmd/api-gateway/main.go
│       ├── internal/
│       │   ├── config/          # env-var loading, typed
│       │   ├── logging/         # structured logger + PII-scrub boundary
│       │   ├── httpserver/      # net/http mux, health handler
│       │   └── db/              # pgx pool, valkey client, migration runner hook
│       ├── migrations/          # golang-migrate; Phase 0 has one placeholder migration
│       └── go.mod
├── packages/
│   └── shared-schemas/
│       └── openapi/
│           └── ukyc.yaml        # OpenAPI 3.1 — Phase 0: health endpoint + shared-schemas v0
├── deploy/
│   └── docker-compose.yml
├── docs/
│   ├── phase-status.md
│   └── phase-0/
│       ├── requirements-architecture.md   # this document
│       ├── backlog.md                     # next step, not yet written
│       └── sprint-0.1-plan.md             # after backlog
├── .golangci.yml
├── .github/workflows/ci.yml
└── README.md
```

### 5.2 Local Dev Topology

```
                     Developer Machine
        ┌───────────────────────────────────────────┐
        │                Docker Compose               │
        │                                              │
HTTP    │   ┌─────────────┐                            │
:8080 ─▶│   │ api-gateway │──┬────────────▶ PostgreSQL │
        │   │    (Go)     │  │              :5432       │
        │   └─────────────┘  └────────────▶  Valkey     │
        │                                    :6379       │
        └───────────────────────────────────────────┘
```

Single service, two dependencies, one entrypoint. Nothing else runs yet.

### 5.3 Request Flow (Phase 0's only real flow)

```
GET /healthz
     │
     ▼
httpserver (net/http, pattern routing)
     │
     ├──▶ db.Ping(Postgres)
     ├──▶ db.Ping(Valkey)
     │
     ▼
200 {"status":"ok","postgres":"ok","valkey":"ok"}
   (or 503 with the specific failing dependency named)
```

### 5.4 Configuration

Plain env vars, loaded once at startup into a typed struct (`internal/config`). No Viper, no
remote config source. Fields for Phase 0: `PORT`, `POSTGRES_DSN`, `VALKEY_ADDR`, `LOG_LEVEL`, and
a placeholder `SECRETS_PATH` (unused — see 5.6).

### 5.5 Logging

Structured JSON to stdout via stdlib `log/slog`. A thin wrapper (`internal/logging`) is the *only*
sanctioned way to log — it takes a field allowlist/denylist so that if Phase 1 adds a field like
`applicant_dob`, it's scrubbed by construction rather than by someone remembering to redact it in
a handler. Phase 0 itself has nothing sensitive to log; the wrapper exists so this is never an
afterthought.

### 5.6 Secrets (path only)

Config includes a `SECRETS_PATH` value pointing at where OpenBao *would* be mounted, but nothing
reads from it yet — Phase 0's actual Postgres/Valkey credentials still come from plain env vars
(fine for local dev). This is the "minimum foundation/interface necessary" your rule #12 allows;
real OpenBao integration is Phase 2.

### 5.7 API Contract Pipeline

```
ukyc.yaml (hand-written OpenAPI 3.1)
     │
     ▼  oapi-codegen
generated/ (Go server interfaces + types)
     │
     ▼
httpserver implements the generated interface
```

Phase 0 proves this pipeline end-to-end on a single trivial endpoint (`/healthz`) so Phase 1 adds
real endpoints to an already-working codegen flow instead of building it under pressure later.
The six shared-schemas v0 entities live in the same `ukyc.yaml` as `components.schemas` —
OpenAPI 3.1 aligns with JSON Schema natively, so one file covers both the "shared contracts with
JSON Schema + OpenAPI" requirement and the codegen source. They're referenced by nothing yet
(no endpoint returns them) — Phase 0 just fixes their shape.

### 5.8 Source Control & Dev Workflow

Confirmed: **GitHub**, private repository, throughout development (per the cloud/production
plan doc). Google Drive is archive-only, never live source. Standing workflow from Phase 0
onward:

- Feature branches, PRs, normal review — no direct pushes to `main`
- CI (GitHub Actions) must pass before merge
- No secrets, private keys, or credentials ever committed — none exist yet in Phase 0, but the
  habit starts here
- Local dev is Mac + Docker Compose; no cloud compute in Phase 0 (cloud is introduced only in
  Phase 3 for ML, per the cloud/production plan)

### 5.9 CI Pipeline

```
push/PR ──▶ go vet ──▶ golangci-lint ──▶ go test ./... ──▶ docker build (sanity only)
```

`govulncheck`, `gosec`, and container scanning (Trivy/Grype) are explicitly deferred to Phase 2
per your tech stack doc — Phase 0's CI is lint + vet + test.

---

## 6. Forward-Compatibility Notes (per your rule #9)

Choices made now that deliberately leave room, without building the future thing:

- `go.work` workspace shape accommodates a second Go module (or the Python `ml-inference-gateway`
  as a sibling directory) without restructuring in Phase 3
- OpenAPI-as-source-of-truth means Phase 1's real endpoints are additive to the spec, not a
  retrofit
- The logging PII-scrub boundary means Phase 1's first real domain field arrives into an
  already-safe logging path
- `internal/db` wraps both Postgres and Valkey behind small interfaces, so Phase 2's real crypto
  and Phase 3's async task queue (Valkey Streams) attach to an existing client rather than a
  bespoke one

None of this is Trust Mesh, ML, or crypto infrastructure — it's just not painting Phase 1–3 into
a corner.

---

## 7. Epics Preview (full breakdown comes in Backlog Creation — next step, not yet written)

- **Epic 0.1** — Repository & Workspace Scaffolding
- **Epic 0.2** — Core Service Skeleton (boot, config, health endpoint)
- **Epic 0.3** — Data Layer Foundations (Postgres + migrations, Valkey connectivity)
- **Epic 0.4** — API Contract & Shared-Schemas v0 (OpenAPI skeleton + codegen pipeline +
  `VerificationSession`/`Evidence`/`Feature`/`ScoreResult`/`PolicyDecision`/`AuditEvent` shapes)
- **Epic 0.5** — CI & Quality Gates
- **Epic 0.6** — Local Dev Environment (Docker Compose)
- **Epic 0.7** — Logging & Secrets-Path Foundations

## 8. Definition of Done for Phase 0

Per your rule #4, minimum for Phase 0 specifically:

- All 7 epics above implemented and merged
- `docker compose up` gives a working stack from a clean clone
- `/healthz` correctly reports 200/503 based on real Postgres/Valkey connectivity (tested by
  actually stopping a dependency, not just the happy path)
- CI red on lint failure, red on test failure — verified, not assumed
- No secret in source control (verified by a manual check, since scanning tooling is Phase 2)
- `docs/phase-0/` contains this document, the backlog, and the sprint plan, all reflecting what
  was actually built
- Known issues/deferrals documented (e.g. "SECRETS_PATH is unused — Phase 2")
- Your explicit acceptance

---

## 9. Open Assumptions Needing Your Confirmation

1. **Go module path** — placeholder used: `github.com/<your-org>/ukyc`. What should this actually be?
   (Blocks nothing yet — trivial find/replace whenever you have the real org/repo name.)
2. ~~Code host / CI~~ — **RESOLVED**: GitHub confirmed, private repo, GitHub Actions for CI.
3. **Monorepo** — confirmed by the `/packages/shared-schemas` reference in your tech-stack doc;
   proceeding on that basis.
4. **License** — no license file scoped yet; say if Phase 0 should include one (and which).

## 10. Related Documents

This document now sits alongside three project-level references — bring all of them (plus
`docs/phase-status.md`) into any new planning chat:

- `identity-gateway-tech-stack.md` — tool/library/version choices per layer
- `identity-gateway-roadmap.md` — the phase-gate process rule itself
- `cloud-development-production-plan.md` — dev machine, cloud compute, source control, and
  cost strategy (Mac-first, GitHub as source of truth, cloud compute deferred to Phase 3 ML,
  production infra deferred to Phase 6)

---

## Next Step

Per your Phase Gate, this needs your review (Architecture Review) before I move to **Backlog
Creation**: breaking the 7 epics above into Features → User Stories → Acceptance Criteria, then
Sprint Planning for Sprint 0.1.

Let me know: approve as-is, or tell me what to change.
