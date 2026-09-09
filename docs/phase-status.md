# uKYC — Project Phase Status

_Last updated: Phase 0 planning, session 1 (Architecture + Backlog + Sprint 0.1 Plan all
drafted, awaiting your review)_

**Bring this file into any new planning chat**, along with `identity-gateway-tech-stack.md`,
`identity-gateway-roadmap.md`, and `cloud-development-production-plan.md`. Together they're
enough for a fresh chat to pick up exactly where this one left off, with no re-briefing needed.

Coding itself happens in Claude Code / your IDE against the real repo — this file tracks the
*planning* side (phase-gate steps), not the code.

---

## Phase-Level Status

```
Phase 0 — Foundations                          IN PROGRESS
Phase 1 — Core Walking Skeleton                LOCKED
Phase 2 — Core Hardening                       LOCKED
Phase 3 — AI/ML Platform                       LOCKED
Phase 4 — Mock Ecosystem                       LOCKED
Phase 5 — Trust Mesh + Consortium Ledger       LOCKED
Phase 6 — Production Operations & Scale        LOCKED
```

## Phase 0 — Internal Progress

Tracked against your Phase Structure (rule #7):

- [x] Phase Requirements — drafted in `docs/phase-0/requirements-architecture.md`
- [x] Architecture — drafted, same file — **awaiting your review/approval**
- [~] UML / Diagrams — ASCII topology + flow diagrams included inline; no separate UML needed at this scale yet
- [x] Epics — 7 epics, fully broken down in `docs/phase-0/backlog.md`
- [x] Features — 17 features, in `docs/phase-0/backlog.md` — **awaiting your review**
- [x] User Stories — 23 stories (21 startable, 2 blocked on your decisions), same file
- [x] Acceptance Criteria — per-story, same file
- [x] Sprint Planning (Sprint 0.1) — drafted in `docs/phase-0/sprint-0.1-plan.md` — **awaiting your review**
- [ ] Implementation — not started (Claude Code / IDE, not a planning chat)
- [ ] Testing — not started
- [ ] Security Review — not started
- [ ] Sprint Review — not started
- [ ] Retrospective — not started
- [ ] Phase Review — not started
- [ ] Phase Gate — not passed

## Open Items Blocking Progress

1. Three docs need your approval or requested changes: `requirements-architecture.md`,
   `backlog.md`, `sprint-0.1-plan.md` (all in `docs/phase-0/`).
2. Remaining open assumptions: Go module path, license. Both non-blocking — flagged in the
   backlog as deferred stories (0.1/S6, 0.1/S7).
3. `backlog.md`'s shared-schemas v0 field proposals (Epic 0.4/S3) are Claude's best-practice
   inference, not derived from an approved spec — worth a closer look than the rest before
   accepting.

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
- **Toolchain:** implementation will happen via Claude Code (possibly inside Google Antigravity,
  which can host it), against this repo. Planning may also involve Gemini/Antigravity going
  forward — whichever tool plans, output lands back in `docs/` as portable markdown.
- **Repo bridge file:** `CLAUDE.md` added at repo root — auto-loaded by Claude Code every
  session, states the phase-gate rule, points to `docs/phase-status.md` and the rest.

## Workflow

- Planning for each phase happens in a fresh chat.
- Implementation happens in Claude Code / your IDE, against the actual repo.
- This file is updated at the end of each planning session and at every phase-gate transition.
- Start of next chat: upload this file + the two source docs, state where you left off (or just
  say "continue"), and planning resumes with full context.
