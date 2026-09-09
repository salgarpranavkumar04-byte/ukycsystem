# AGENTS.md — Project Instructions

Auto-loaded by Antigravity (and other AGENTS.md-aware tools) at the start of every session in
this repo. Read this first. (Claude Code reads the equivalent `CLAUDE.md` at repo root — same
content, kept in sync — since it doesn't read this file.)

## Non-negotiable project rule

uKYC follows a strict phase-by-phase development rule — full text in
`docs/identity-gateway-roadmap.md`. Summary:

- Seven technical phases, 0 through 6, built strictly in order — no overlap.
- Never implement a future phase's feature "because it'll be needed eventually." If a genuine
  dependency requires a minimal interface early, build only that minimum, not the full feature.
- A phase isn't complete until it passes its full Phase Gate: requirements, architecture,
  implementation, unit/integration/failure-path tests, security review, documentation, and
  explicit acceptance.

**Before writing any code: read `docs/phase-status.md`.** It states the current phase and what's
approved vs. still open. If asked to implement something, identify which phase it belongs to
first. If it belongs to a locked future phase, say so and don't build it — flag it for the
backlog instead.

## Where things live

- `docs/phase-status.md` — current phase, what's done, what's open. Check first, update last.
- `docs/identity-gateway-roadmap.md` — the phase-gate rule itself
- `docs/identity-gateway-tech-stack.md` — approved tools/libraries/versions per layer
- `docs/cloud-development-production-plan.md` — dev machine, cloud compute, source control, and
  cost strategy (Mac-first; GitHub is the source of truth; cloud compute only from Phase 3 on)
- `docs/phase-0/`, `docs/phase-1/`, … — per-phase requirements, architecture, backlog, sprint plans

## Workflow

- Feature branches + PRs; no direct pushes to `main`.
- CI (GitHub Actions) must pass before merge.
- No secrets, keys, or credentials in code, config, or logs — ever.
- After finishing a piece of work, update `docs/phase-status.md` to reflect it, so the next
  session (in any tool) picks up an accurate state.
