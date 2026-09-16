# uKYC — Project Phase Status

_Last updated: 2026-09-15 — Phase 0 Sprint 0.1: all 8 implementation batches committed on
`feature/phase-0-sprint-0.1-batch-1`; PR open against `main`; awaiting CI green + acceptance.
Phase 1 pre-gate planning: DRAFT architecture package written in `docs/phase-1/` on branch
`docs/phase-1-architecture-draft` (not yet committed). Phase 1 remains LOCKED._

**Bring this file into any new planning chat**, along with `identity-gateway-tech-stack.md`,
`identity-gateway-roadmap.md`, and `cloud-development-production-plan.md`. Together they're
enough for a fresh chat to pick up exactly where this one left off, with no re-briefing needed.

Coding itself happens in Claude Code / your IDE against the real repo — this file tracks the
*planning* side (phase-gate steps), not the code.

---

## Phase-Level Status

```
Phase 0 — Foundations                          IN PROGRESS (PR open, awaiting CI green + acceptance)
Phase 1 — Core Walking Skeleton                LOCKED (DRAFT architecture package exists; proposed split 1A/1B pending ADR-001)
Phase 2 — Core Hardening                       LOCKED
Phase 3 — AI/ML Platform                       LOCKED
Phase 4 — Mock Ecosystem                       LOCKED
Phase 5 — Trust Mesh + Consortium Ledger       LOCKED
Phase 6 — Production Operations & Scale        LOCKED
```

## Phase 0 — Internal Progress

Tracked against your Phase Structure (rule #7):

- [x] Phase Requirements — drafted in `docs/phase-0/requirements-architecture.md`
- [x] Architecture — drafted, same file
- [~] UML / Diagrams — ASCII topology + flow diagrams included inline; no separate UML needed at this scale yet
- [x] Epics — 7 epics, fully broken down in `docs/phase-0/backlog.md`
- [x] Features — 17 features, in `docs/phase-0/backlog.md`
- [x] User Stories — 23 stories (21 implemented, 2 deferred by design: S6 license, S7 module path)
- [x] Acceptance Criteria — per-story, same file
- [x] Sprint Planning (Sprint 0.1) — in `docs/phase-0/sprint-0.1-plan.md`
- [x] Implementation — **all 8 batches committed** on `feature/phase-0-sprint-0.1-batch-1`
  - Batch 1 `d8af084`: repo scaffold, go.work, directory layout, README, .gitignore, branch protection
  - Batch 2 `d8af084`: logging wrapper with PII-scrub boundary (`internal/logging`)
  - Batch 3 `6588ef7`: service boot, config loader, graceful shutdown, /healthz
  - Batch 4 `f8d5616`: Postgres pool (pgx v5), golang-migrate, Valkey client — all wired to /healthz
  - Batch 5 `9a94cf1`: OpenAPI skeleton (ukyc.yaml), oapi-codegen pipeline, shared-schemas v0 (6 entity shapes)
  - Batch 6 `b2e3a23`: SECRETS_PATH placeholder + known-issues entry
  - Batch 7 `062da5b`: Docker Compose stack (postgres + valkey + api-gateway) + .env.example
  - Batch 8 `56b3917`: CI workflow (GitHub Actions, Postgres+Valkey service containers) + golangci-lint config
- [ ] Testing — integration tests written and committed; CI run on PR confirms pass/fail
- [ ] Security Review — manual check: no secrets in source control (visual pass done; scanner tooling is Phase 2)
- [ ] Sprint Review — to be filled after PR merges and you accept
- [ ] Retrospective — to be filled after PR merges
- [ ] Phase Review — to be filled after PR merges
- [ ] Phase Gate — **not yet passed** (requires CI green + your explicit acceptance)

## Open Items Before Phase Gate

1. **CI must go green** on the PR. Fixes so far:
   - golangci-lint v2 config schema (`fe2ad43`, `d85fa3a`)
   - 9 `errcheck` findings (unchecked `Close`/`Remove`/`Kill`/`Setenv`) fixed; tests now use `t.Setenv`
   - `main_test.go` no longer hardcodes `/usr/local/go/bin/go` (breaks on Actions runners)
   - Go version aligned to `go.mod` (1.25.x): CI uses `go-version-file`, Dockerfile uses `golang:1.25-alpine`
   Locally verified: `golangci-lint run` 0 issues, `go vet` clean, `go test -race` passes. Docker build not
   verified locally (no Docker on this machine) — CI confirms.
2. **DoD spot-checks** — `/healthz` 503 test actually stops a container (integration test exists in
   `postgres_test.go`/`valkey_test.go`); confirm CI catches a deliberate bad push.
3. **Your explicit acceptance** — you say "Phase 0 done" -> Phase Gate passes -> Phase 1 unlocks.
4. Non-blocking deferred: S6 (LICENSE file), S7 (final Go module path — mechanical find-replace once org/repo name decided).

## Phase 1 — Pre-Gate Planning (does not unlock Phase 1)

- [x] Architecture review and redesign of the *Phase 1 Advanced Reusable-KYC Core* baseline, written as a
      **DRAFT** package in `docs/phase-1/` (README, 18 topic files, 25 ADRs). Covers the critique of the
      baseline, the earlier baseline's reviewer notes (A1/A2), the `kyc-liveness-system` engine and the Phase 0 contracts.
- [ ] **ADR-001 acceptance** (Phase 1 split into Gate 1A + Gate 1B; roadmap amendment). Until accepted,
      `identity-gateway-roadmap.md`, `identity-gateway-tech-stack.md` and `cloud-development-production-plan.md`
      stay as committed.
- [ ] Open decisions OD-1 … OD-17 in `docs/phase-1/16-phase-boundaries-and-roadmap.md` §47.
- [ ] Phase 1A backlog and sprint plan: after the Phase 0 gate passes and ADR-001 is accepted (epic P1.0).
- Engine-side work (Provider Contract v1 change list E1–E22) is tracked for the liveness engine repo, not this repo.

## Decisions Log

- **Code host:** GitHub, private repository, throughout development. GitHub Actions for CI.
  Google Drive is archive-only, never live source. (Source: `cloud-development-production-plan.md`)
- **Dev environment:** Mac (16 GB RAM) is primary dev machine through Phase 0–2; Docker Compose
  for local services. No cloud compute until Phase 3 (ML); no production cloud infra until
  Phase 6. (Source: `cloud-development-production-plan.md`)
- **Phase 0 scope addition:** shared-schemas v0 (OpenAPI `components.schemas` shapes for
  `VerificationSession`, `Evidence`, `Feature`, `ScoreResult`, `PolicyDecision`, `AuditEvent`)
  is now part of Phase 0 — contract-only, no persistence. (Source: `cloud-development-production-plan.md`,
  folded into the architecture doc's Epic 0.4.)
- **Toolchain:** implementation happens via Claude Code / Antigravity IDE against this repo.
  Planning may also involve Gemini/Antigravity — whichever tool plans, output lands back in
  `docs/` as portable markdown.
- **Repo bridge file:** `CLAUDE.md` added at repo root — auto-loaded by Claude Code every
  session, states the phase-gate rule, points to `docs/phase-status.md` and the rest.
- **Phase 1 planning (2026-09-15):** the advanced baseline conflicts with the committed roadmap
  (crypto Phase 2, ML Phase 3, consent/reuse Phase 5). Decision: write a DRAFT package and propose the
  amendment via ADR-001; do not edit the roadmap until accepted. (Source: `docs/phase-1/README.md`)
- **Phase 1 key custody (proposed):** each institution's signing keys live in a separate signing-agent
  process with its own secrets mount; never in PostgreSQL or the core. (Source: ADR-018)
- **Phase 1 liveness integration (proposed):** Liveness Provider Contract v1 + engine change list; the core
  uses a labelled stand-in and an HTTP adapter whose results are always `UNVALIDATED_MODEL`. (Source: ADR-024)
- **Phase 1 package format:** multi-file markdown under `docs/phase-1/`, one file per ADR.

## Workflow

- Planning for each phase happens in a fresh chat.
- Implementation happens in Claude Code / your IDE, against the actual repo.
- This file is updated at the end of each planning session and at every phase-gate transition.
- Start of next chat: read AGENTS.md + this file, run git status/log, then resume.
