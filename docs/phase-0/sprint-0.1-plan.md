# uKYC — Phase 0: Sprint 0.1 Plan — DRAFT v1

**Phase:** 0 — Foundations
**Sprint:** 0.1 (the only sprint planned for Phase 0 — its scope is small enough that splitting
it further would be process for its own sake; revisit if it turns out to run long)
**Depends on:** `docs/phase-0/backlog.md` (approved)

---

## Sprint Goal

A clean `git clone` → `docker compose up` gives a running `api-gateway` that correctly reports
its own health against real Postgres and Valkey, behind a green CI pipeline, with the OpenAPI
contract (including shared-schemas v0) proven end-to-end through codegen. No business logic —
that's Phase 1.

## Definition of Ready

Before Sprint 0.1 implementation starts:

- [ ] `docs/phase-0/requirements-architecture.md` approved (or approved-with-edits)
- [ ] `docs/phase-0/backlog.md` approved (or approved-with-edits)
- [ ] Open assumptions resolved *or* explicitly accepted as non-blocking — module path can stay
      a placeholder, license can stay deferred; both are fine to enter the sprint unresolved
- [ ] Dev machine ready: Go and Docker installed on the Mac (per the cloud/production plan)
- [ ] GitHub repo exists (private) — or is created as the sprint's first action

## Sprint Backlog (execution order)

Batched by dependency, not by epic number — later batches build on earlier ones.

| Batch | Epic.Stories | What it delivers |
|---|---|---|
| 1 | 0.1 / S1–S5 | Repo, `go.work`, directory layout, README, `.gitignore`, GitHub repo + branch protection |
| 2 | 0.7 / S1 | Logging wrapper with PII-scrub boundary (needed before anything logs) |
| 3 | 0.2 / S1–S4 | Service boots, config loads, graceful shutdown, `/healthz` |
| 4 | 0.3 / S1–S3 | Postgres pool, migration tooling, Valkey client — all wired into `/healthz` |
| 5 | 0.4 / S1–S3 | OpenAPI skeleton, codegen pipeline, shared-schemas v0 (six entity shapes) |
| 6 | 0.7 / S2 | `SECRETS_PATH` placeholder |
| 7 | 0.6 / S1–S2 | Docker Compose stack + `.env.example` |
| 8 | 0.5 / S1–S2 | CI workflow reaches its final form, lint config finalized |

**Practical note on Batch 8:** the CI workflow file shouldn't literally wait until last to exist
— stand up a thin version (`go vet` + `go build`) right after Batch 1 so every later batch is
already protected by *something*, then add `golangci-lint` and the Postgres/Valkey service
containers as Batches 3–5 give it real things to test. Batch 8 is where it reaches the full AC
in `backlog.md`, not where it starts.

**Deferred within the sprint (not blocking sprint completion):**
- 0.1 / S6 — LICENSE file (your decision)
- 0.1 / S7 — final Go module path (your decision)

## Definition of Done (Sprint 0.1 = Phase 0, since this is the only sprint)

Mirrors the Phase 0 Definition of Done from the architecture doc:

- [ ] All non-deferred stories (21 of 23) complete
- [ ] `docker compose up` gives a working stack from a clean clone
- [ ] `/healthz` correctly reports 200/503 based on real Postgres/Valkey connectivity — proven
      by actually stopping a dependency in a test, not just the happy path
- [ ] CI demonstrably red on a lint failure and on a test failure (verified, not assumed —
      break something on purpose once, confirm CI catches it, then fix it)
- [ ] No secret in source control (manual check — scanning tooling is Phase 2)
- [ ] `docs/phase-0/` contains this plan, the backlog, and the architecture doc, all reflecting
      what was actually built (update any that drifted during implementation)
- [ ] Known issues documented (e.g. "`SECRETS_PATH` unused — Phase 2", any deferred stories)
- [ ] `docs/phase-status.md` updated to reflect Phase 0 complete
- [ ] Your explicit acceptance → Phase Gate passes → Phase 1 unlocked

## Sprint Review

*(to be filled in after the sprint runs — what was actually built, demo notes, deviations from
plan)*

## Retrospective

*(to be filled in after the sprint runs — what went well, what to change for Sprint 1.1)*

---

## Next Step

Once you approve this (and the backlog), Phase 0 is fully specified end-to-end and ready to hand
to Claude Code for Batch 1. I'll update `docs/phase-status.md` to reflect Backlog + Sprint
Planning as done, with Implementation now the open item.
