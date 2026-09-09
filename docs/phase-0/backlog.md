# uKYC — Phase 0: Backlog
## Epics → Features → User Stories → Acceptance Criteria — DRAFT v1

**Phase:** 0 — Foundations
**Depends on:** `docs/phase-0/requirements-architecture.md` (architecture review)
**Feeds into:** `docs/phase-0/sprint-0.1-plan.md`

Two notes before the backlog itself:

- **Granularity stops at User Story + Acceptance Criteria.** Your Phase Structure's smallest
  unit is Tasks, but pre-writing tasks here would go stale before Sprint 0.1 even starts —
  Claude Code can track its own task list per story during implementation. Stories + AC are the
  durable contract; tasks are execution-time detail.
- **"Reviewed through the normal Git workflow" for a team of one** means self-review via diff +
  green CI, not third-party approval — flagging this now so the AC below don't silently assume
  a reviewer who doesn't exist.

---

## Epic 0.1 — Repository & Workspace Scaffolding

### Feature 0.1.1 — Monorepo & Go workspace

- **S1.** As a developer, I want a `go.work` workspace initialized so multiple Go modules can
  coexist later without restructuring.
  **AC:** `go.work` at repo root, `use ./services/api-gateway`; `go build ./...` succeeds from root.
- **S2.** As a developer, I want the approved directory layout in place so the repo matches the
  architecture doc.
  **AC:** `services/`, `packages/shared-schemas/openapi/`, `deploy/`, `docs/` exist as committed
  directories (placeholder files where otherwise empty); layout matches architecture §5.1.
- **S3.** As a developer, I want a root README with a quickstart so a clean clone is
  self-explanatory.
  **AC:** README states project purpose in one line, prerequisites (Go, Docker), `docker compose
  up` quickstart, and links to `docs/phase-status.md`.
- **S4.** As a developer, I want a `.gitignore` tuned for Go + Docker so build junk never gets
  committed.
  **AC:** ignores `/bin`, `*.env` (but not `.env.example`), `.DS_Store`, IDE folders — does
  **not** ignore `generated/` (that's committed per architecture §4, never hand-edited but always
  version-controlled).

### Feature 0.1.2 — GitHub repository setup

- **S5.** As a developer, I want the private GitHub repo created with branch protection so
  nothing lands on `main` without passing CI.
  **AC:** repo is private; branch protection on `main` requires the CI status check to pass;
  solo-dev workflow is self-merge-after-green, not blocked on a second approver.
- **S6.** As a developer, I want a LICENSE file so the repo's terms are explicit.
  **AC:** ⚠️ **BLOCKED** — awaiting your license choice (open assumption #4 in the architecture
  doc). Doesn't block anything else; add whenever you decide.
- **S7.** As a developer, I want the real Go module path set so imports aren't placeholder
  paths.
  **AC:** ⚠️ **BLOCKED** — awaiting your org/repo name (open assumption #1). Not blocking:
  `github.com/<your-org>/ukyc` is a mechanical find-replace whenever you have the real path.

---

## Epic 0.2 — Core Service Skeleton

### Feature 0.2.1 — Service bootstrap

- **S1.** As a developer, I want `api-gateway` to boot, read config, and serve HTTP so there's a
  running process to build on.
  **AC:** `go run ./services/api-gateway/cmd/api-gateway` starts, logs a structured "server
  started" line via the logging wrapper (Epic 0.7), and listens on `$PORT`.
- **S2.** As a developer, I want graceful shutdown so the process doesn't drop connections on
  SIGINT/SIGTERM.
  **AC:** server calls `Shutdown(ctx)` on signal; integration test sends SIGTERM and confirms
  clean exit within a bounded timeout.

### Feature 0.2.2 — Configuration

- **S3.** As a developer, I want env vars loaded into a typed config struct at startup so
  misconfiguration fails fast and loudly.
  **AC:** `internal/config` loads `PORT`, `POSTGRES_DSN`, `VALKEY_ADDR`, `LOG_LEVEL`,
  `SECRETS_PATH`; missing a required var exits non-zero with a clear message naming the
  missing var; unit tests cover both the happy path and each missing-var case.

### Feature 0.2.3 — Health endpoint

- **S4.** As an operator, I want `GET /healthz` to report real dependency status so I can tell
  the service apart from its dependencies when something's down.
  **AC:** 200 `{"status":"ok","postgres":"ok","valkey":"ok"}` when both are reachable; 503
  naming the specific failing dependency when one isn't (proven by an integration test that
  actually stops the Postgres container, not just a mocked failure).

---

## Epic 0.3 — Data Layer Foundations

### Feature 0.3.1 — Postgres connectivity

- **S1.** As a developer, I want a pooled `pgx` v5 connection so the service talks to Postgres
  reliably.
  **AC:** `internal/db` exposes a configured pool (sane max-conns/timeout) and `Ping(ctx)`;
  integration test runs against a real Dockerized Postgres, not a mock.

### Feature 0.3.2 — Migration tooling

- **S2.** As a developer, I want `golang-migrate` wired end-to-end so the migration pipeline is
  proven before Phase 1 needs real tables.
  **AC:** one placeholder migration exists; `migrate up` and `migrate down` both run cleanly
  against a fresh DB; migration files live in `services/api-gateway/migrations/` and are
  invoked by the Docker Compose entrypoint (or a documented manual step).

### Feature 0.3.3 — Valkey connectivity

- **S3.** As a developer, I want a `go-redis`-compatible client wired to Valkey so connectivity
  is proven, even though nothing caches anything yet.
  **AC:** `internal/db` exposes `Ping(ctx)` for Valkey; integration test against a real
  Dockerized Valkey.

---

## Epic 0.4 — API Contract & Shared-Schemas v0

### Feature 0.4.1 — OpenAPI skeleton

- **S1.** As a developer, I want `/healthz` described in OpenAPI 3.1 so the contract-first
  pipeline has something real to generate from.
  **AC:** `packages/shared-schemas/openapi/ukyc.yaml` defines the `/healthz` path and response
  schema; spec passes `oapi-codegen`'s own validation (or a linter of your choice — flag if you
  want Spectral/Redocly added, not assumed here).

### Feature 0.4.2 — Codegen pipeline

- **S2.** As a developer, I want Go server interfaces generated from the spec so hand-written
  and generated code never drift apart.
  **AC:** `go generate ./...` (or an equivalent make target) regenerates `generated/` from
  `ukyc.yaml` deterministically; `httpserver` implements the generated interface for `/healthz`;
  generated code is committed, never hand-edited (enforced by convention + code comment, not
  tooling, in Phase 0).

### Feature 0.4.3 — Shared-schemas v0 entity shapes

- **S3.** As a developer, I want first-pass OpenAPI shapes for the six Phase-1 entities so Phase
  1 builds against a stable, already-reviewed contract instead of inventing one under pressure.

  > ⚠️ **Assumption flag:** no full functional spec exists yet (confirmed earlier in this
  > project). The field lists below are my best-practice first pass, inferred from the
  > session-state-machine and scoring-pipeline description in your cloud/production plan doc —
  > **not** derived from a spec you've approved. Treat these as a proposal to accept, edit, or
  > replace, not a settled design. Phase 1 is where they become real tables and get finalized
  > against actual requirements.

  Proposed v0 shapes (`components.schemas` in `ukyc.yaml`, contract only — no endpoint uses them
  yet, no persistence):

  - `VerificationSession` — `id` (uuid), `tenant_id` (uuid), `status` (enum matching the
    Phase-1 state machine: `CREATED`, `DOCUMENT_PENDING`, `DOCUMENT_VERIFIED`,
    `LIVENESS_PENDING`, `LIVENESS_VERIFIED`, `IDENTITY_PENDING`, `IDENTITY_VERIFIED`,
    `SCORING`, `DECISION_MADE`, plus terminal outcomes), `created_at`, `updated_at`
  - `Evidence` — `id` (uuid), `session_id` (uuid), `type` (enum, e.g. `DOCUMENT`, `LIVENESS`,
    `IDENTITY`), `source`, `captured_at`
  - `Feature` — `id` (uuid), `session_id` (uuid), `name`, `value` (number), `confidence`
    (number, 0–1)
  - `ScoreResult` — `id` (uuid), `session_id` (uuid), `base_score`, `adjustment`,
    `final_score` (0–1000, matching the documented clamp range), `tier`
  - `PolicyDecision` — `id` (uuid), `session_id` (uuid), `outcome` (enum: `VERIFIED`,
    `MANUAL_REVIEW`, `REJECTED`), `reason`
  - `AuditEvent` — `id` (uuid), `session_id` (uuid, nullable for system-level events),
    `event_type`, `payload_hash`, `created_at`

  **AC:** all six schemas validate as OpenAPI 3.1 `components.schemas`; `oapi-codegen`
  generates corresponding Go structs without error; each schema has a doc comment noting it's a
  Phase-0 contract-only placeholder for Phase 1; confirmed no endpoint in Phase 0 references or
  returns them.

---

## Epic 0.5 — CI & Quality Gates

### Feature 0.5.1 — GitHub Actions pipeline

- **S1.** As a developer, I want CI to run on every push/PR so broken code can't merge.
  **AC:** `.github/workflows/ci.yml` runs `go vet`, `golangci-lint`, `go test ./...` (with
  Postgres + Valkey as service containers for integration tests), and a Docker build sanity
  check; any step failing fails the whole run.

### Feature 0.5.2 — Lint configuration

- **S2.** As a developer, I want a sane `golangci-lint` baseline so style/correctness issues
  are caught automatically.
  **AC:** `.golangci.yml` enables at minimum `govet`, `staticcheck`, `errcheck`, `unused`;
  `golangci-lint run` passes clean on the Phase 0 codebase; how to run it locally is documented
  in the README.

---

## Epic 0.6 — Local Dev Environment

### Feature 0.6.1 — Docker Compose stack

- **S1.** As a developer, I want `docker compose up` to give me a working stack from a clean
  clone so onboarding is one command.
  **AC:** `deploy/docker-compose.yml` defines `postgres`, `valkey`, `api-gateway` with
  healthchecks and `depends_on: condition: service_healthy`; `api-gateway` doesn't accept
  traffic until its dependencies are healthy; documented in README.

### Feature 0.6.2 — Environment template

- **S2.** As a developer, I want a `.env.example` so local setup needs no guessing.
  **AC:** `.env.example` documents every var from Feature 0.2.2 with safe local-dev defaults
  (no real secrets); copying it to `.env` is sufficient for `docker compose up` to work.

---

## Epic 0.7 — Logging & Secrets-Path Foundations

### Feature 0.7.1 — Structured logging wrapper

- **S1.** As a developer, I want a single sanctioned logging path with a PII-scrub boundary so
  Phase 1's first sensitive field can't accidentally reach a log unredacted.
  **AC:** `internal/logging` wraps `log/slog`, JSON to stdout, with a field allow/deny
  mechanism; unit test proves a denylisted field (test uses a stand-in like
  `applicant_dob`) is stripped from output; Feature 0.2.1/0.2.3 handlers log only through this
  wrapper.

### Feature 0.7.2 — Secrets-path placeholder

- **S2.** As a developer, I want a `SECRETS_PATH` config slot that exists but does nothing yet,
  so Phase 2's real OpenBao integration has somewhere to attach without a Phase-0 detour into
  KMS.
  **AC:** config loader accepts and stores `SECRETS_PATH`; code comment + Known Issues entry
  both state it's unused until Phase 2; no code path reads a secret from it.

---

## Backlog Summary

| Epic | Features | Stories | Blocked stories |
|---|---|---|---|
| 0.1 Repository & Workspace | 2 | 7 | S6 (license), S7 (module path) |
| 0.2 Core Service Skeleton | 3 | 4 | — |
| 0.3 Data Layer Foundations | 3 | 3 | — |
| 0.4 API Contract & Shared-Schemas | 3 | 3 | — |
| 0.5 CI & Quality Gates | 2 | 2 | — |
| 0.6 Local Dev Environment | 2 | 2 | — |
| 0.7 Logging & Secrets-Path | 2 | 2 | — |
| **Total** | **17** | **23** | **2** |

21 of 23 stories are immediately startable. The 2 blocked ones don't block anything else — they
can land whenever you decide the license and final module path.

## Next Step

This needs your review before Sprint Planning. Once approved (or corrected), I'll turn it into
`docs/phase-0/sprint-0.1-plan.md`.
