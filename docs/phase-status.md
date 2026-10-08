# uKYC — Project Phase Status

_Last updated: 2026-10-09 — **Phase 2B BUILD COMPLETE, awaiting Gate 2B acceptance** (steps 1–13 built — step 13's destruction of migrated legacy copies decided by the product owner 2026-10-09; gate evidence in `docs/phase-2b/README.md`, threat walk in `docs/phase-2b/threat-walk.md`, drill `scripts/drills/institution-nodes.sh`). **Phase 2B institution nodes built (2026-10-09):** one node per institution with its own PostgreSQL role and database, storage, Valkey ACL user, key and mTLS identity; resumable provisioning; reuse across real nodes; legacy credential export; see `docs/phase-2b/README.md`. **Gate 2 PASSED 2026-10-08** by the product owner's explicit acceptance; item
4's open parts (gateway digest keyring on disk, OpenBao policies between core and agent tokens) moved to
Phase 6. **Phase 2B (Institution Custody & Institution-Driven Reuse) inserted before Phase 3 and IN
PROGRESS** — scope, decisions and ADR-027–030 in `docs/phase-2b/`. **Built 2026-10-08: steps 1–9 and 11**
(government-signature verifiability, institution custody of documents/claims/credentials, block as anchor,
identity resolution, institution-driven reuse checking both signatures, holder channel frozen); steps 10,
12, 13 and the items listed in `docs/phase-2b/README.md` remain. Previously: **Phase 2 BUILD COMPLETE.** All nine
epics are built (P2.1 finished today: signing agents sign in OpenBao), `verify.sh` is green and all five
drills pass; the Gate 2 assessment is under "Phase 2 — Gate 2 readiness" below, with the items that are
open named. **A target architecture — institution-held custody, identity anchor, institution-driven reuse,
no holder app — is PROPOSED, not approved:** `docs/target-architecture/`. Earlier history follows.
— **Phase 1A COMPLETE: Gate 1A passed 2026-09-18** by product-owner acceptance.
**Phase 1B IN PROGRESS: Sprint 1.4 (P1.6, trust registry and signing agents) complete and pushed; its PR
and CI are pending.** Plan and review in `docs/phase-1/sprint-1.4-plan.md`. **Sprint 1.5 (P1.7 issuance,
P1.8 verifier) built: all 8 batches committed locally, reviewed against the design; not yet pushed**, plan,
review and retrospective in `docs/phase-1/sprint-1.5-plan.md`. **Sprint 1.6 (P1.9 holder channel and consent,
P1.10 transfer) complete (2026-09-26)**, review, design pass and retrospective in
`docs/phase-1/sprint-1.6-plan.md`. **Sprint 1.7 (P1.11 reuse onboarding and the reliance graph) complete
(2026-09-29)**, review, design pass and retrospective in `docs/phase-1/sprint-1.7-plan.md`. **Sprint 1.8 (P1.14 KYC change
propagation) complete (2026-10-02)**, review, design pass and retrospective in
`docs/phase-1/sprint-1.8-plan.md`. **Sprint 1.9 (P1.13 failure suite, end-to-end runs, threat
walk-through and Gate 1B) complete (2026-10-02)** — plan, review and retrospective in
`docs/phase-1/sprint-1.9-plan.md`. **Gate 1B PASSED 2026-10-02** by the product owner's explicit
acceptance ("gate 1B accepted, continue with phase 2"): `docs/phase-1/gate-1b-record.md`, eleven items —
ten met, one partial by the liveness decision. **Phase 2 is UNLOCKED and in progress.**
**P1.12 (the liveness adapter) is deferred to the very end of the roadmap, after Phase 6**, by the
product owner's decision of 2026-10-02 ("the liveness we will integrate at last"). Gate 1B is
assessed with the labelled stand-in as the shipped provider; the two checklist rows that name the
adapter are recorded as deferred with their phase, not as passed. Ask for the current engine path
when P1.12 finally starts — a newer copy lives outside `~/Desktop/liveness/`.
Phase 0 gate passed 2026-09-16; ADR-001 accepted._

**Bring this file into any new planning chat**, along with `identity-gateway-tech-stack.md`,
`identity-gateway-roadmap.md`, and `cloud-development-production-plan.md`. Together they're
enough for a fresh chat to pick up exactly where this one left off, with no re-briefing needed.

Coding itself happens in Claude Code / your IDE against the real repo — this file tracks the
*planning* side (phase-gate steps), not the code.

---

## Phase-Level Status

```
Phase 0 — Foundations                          COMPLETE (gate passed 2026-09-16)
Phase 1A — Core Onboarding Skeleton            COMPLETE (gate passed 2026-09-18)
Phase 1B — Reusable Credential Core            COMPLETE (gate passed 2026-10-02)
                                               P1.12 deferred to after Phase 6
Phase 2 — Core Hardening                       COMPLETE (gate passed 2026-10-08)
Phase 2B — Institution Custody & Reuse         BUILT — Gate 2B awaiting acceptance (ADR-027–030)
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
- [x] Testing — integration tests written and committed; locally `go vet` clean, `go build` clean,
      `go test ./...` all packages pass (verified 2026-09-16)
- [x] Security Review — manual check: no secrets in source control (visual pass done; scanner tooling is Phase 2)
- [x] Sprint Review — scaffolding delivered as planned; 21 of 23 stories, 2 deferred by design
- [x] Retrospective — see "Phase 0 Retrospective" below
- [x] Phase Review — foundations serve Phase 1 without rework; contract corrections folded into Phase 1 epic P1.0
- [x] Phase Gate — **PASSED 2026-09-16** by explicit product-owner acceptance

## Phase 0 Retrospective

- **What went well:** contract-first pipeline (OpenAPI -> oapi-codegen) proved itself before real
  endpoints existed; the PII-scrub logging boundary landed before anything sensitive could be logged;
  CI caught real issues (golangci-lint v2 schema, 9 errcheck findings, hardcoded Go path).
- **What to change for Phase 1:** run integration tests locally rather than only in CI. Resolved
  2026-09-16 without Docker: PostgreSQL 18 and Redis are already installed as Homebrew services on
  the dev machine, so the suite runs natively (see README "Local services"). `golangci-lint`
  installed locally the same day.
- **Carried into Phase 1 (epic P1.0):** shared-schemas v0 corrections CR1-CR8
  (`docs/phase-1/12-api-contract.md` §34.6), Compose/CI image alignment to PostgreSQL 18 / Valkey 9,
  DB role split, depguard rules, PII-lint script.

## Closed Items From the Phase 0 Gate

1. **CI** on the PR. Fixes applied:
   - golangci-lint v2 config schema (`fe2ad43`, `d85fa3a`)
   - 9 `errcheck` findings (unchecked `Close`/`Remove`/`Kill`/`Setenv`) fixed; tests now use `t.Setenv`
   - `main_test.go` no longer hardcodes `/usr/local/go/bin/go` (breaks on Actions runners)
   - Go version aligned to `go.mod` (1.25.x): CI uses `go-version-file`, Dockerfile uses `golang:1.25-alpine`
   Locally verified: `golangci-lint run` 0 issues, `go vet` clean, `go test -race` passes. Docker build not
   verified locally (no Docker on this machine) — CI confirms.
2. **DoD spot-checks** — `/healthz` 503 test actually stops a container (integration test exists in
   `postgres_test.go`/`valkey_test.go`); confirm CI catches a deliberate bad push.
3. **Explicit acceptance** — GIVEN 2026-09-16. Phase Gate passed; Phase 1 unlocked.
4. Still deferred, non-blocking: S6 (LICENSE file), S7 (final Go module path — mechanical
   find-replace once org/repo name is decided). Tracked in `docs/phase-0/known-issues.md`.
5. **Open PR** `feature/phase-0-sprint-0.1-batch-1` -> `main` should still be merged on GitHub;
   Phase 1 work branches from it in the meantime.

## Phase 1 — Planning Status

- [x] Architecture review and redesign of the *Phase 1 Advanced Reusable-KYC Core* baseline:
      `docs/phase-1/` (README, 18 topic files, 25 ADRs, commit `5492cfa`). Covers the critique of the
      baseline, the earlier baseline's reviewer notes (A1/A2), the `kyc-liveness-system` engine and
      the Phase 0 contracts.
- [x] **ADR-001 ACCEPTED (2026-09-16)** — Phase 1 delivered as Gate 1A then Gate 1B, building the
      full advanced core. `identity-gateway-roadmap.md` and `identity-gateway-tech-stack.md` amended
      accordingly.
- [x] Scope decision: build **everything as designed** (both gates), not the lean/demo-first variant.
- [x] Phase 1A backlog (`docs/phase-1/backlog-1a.md`): 6 epics, 22 features, 52 stories with
      acceptance criteria.
- [x] Sprint 1.1 plan (`docs/phase-1/sprint-1.1-plan.md`): kernel + crypto foundations, 11 batches.
      Sprint 1.2 (domain, Gate 1A) is planned after 1.1 closes.
- [ ] Open decisions OD-2 … OD-17 in `docs/phase-1/16-phase-boundaries-and-roadmap.md` §47; each is
      needed before the epic that depends on it, not all up front.
- Engine-side work (Provider Contract v1 change list E1–E22) is tracked for the liveness engine repo,
  not this repo. **Ask the product owner for the current engine path before P1.12** — a newer copy
  lives outside `~/Desktop/liveness/`.

## Phase 1A — Implementation Progress

Epics per `docs/phase-1/16-phase-boundaries-and-roadmap.md` §44.

- [x] P1.0 Gate and contract preparation — 7 stories (`a73d704`): CR1–CR7 contract
      corrections, codegen freshness gate, depguard rules, PII lint, PostgreSQL 18 / Valkey 9.
      S7 resolved without Docker: integration tests run against native Homebrew PostgreSQL 18 and
      Redis. Docker Compose remains the CI-equivalent option.
- [x] P1.1 Kernel — done: typed domain identifiers (`42ede59`); database foundation (`63d7714`)
      with four-role separation, append-only enforcement, tenancy tables and a migration command;
      FSM engine with start-up validation, structured errors, actor gating, the first real machine
      (Institution §30.1) and a schema parity test that catches Go/database drift; the applier,
      which writes the state change, its domain event and its audit-chain record in one transaction
      with optimistic concurrency and command idempotency; the transactional outbox with leased
      workers, exponential backoff, dead-letter parking and a documented lock order proven by a
      cross-tenant soak test; the HTTP surface primitives — Argon2id tenant API keys with roles and
      institution capabilities, a deny-by-default authorization table, the PostgreSQL
      Idempotency-Key store and the shared error model wired through the router.
      P1.1 is complete. Next: P1.2, the crypto library.
- [x] P1.2 Crypto library — RFC 8785 canonical JSON under a strict profile, passing the published
      conformance vectors; Ed25519 signing over domain-separated signing objects with the key-purpose
      table, passing the RFC 8032 vectors; the AES-256-GCM envelope with split AAD and STREAM
      chunking; `KeyProvider` with a local development keyring, rotation by rewrap, purpose-of-use
      authorisation and audit; per-claim salted commitments; keyed digests and institution-scoped
      indexes. `trustctl` provides `keyring init` and `audit verify`.

**Sprint 1.1 is complete** (epics P1.0–P1.2, eleven batches). Review and retrospective are in
`docs/phase-1/sprint-1.1-plan.md`. Sprint 1.2 builds the domain on these foundations and ends at
Gate 1A.

- [x] P1.3 Verification and stand-ins — sessions, checks and evidence as separate machines with
      mandatory provenance; provider calls off the transaction path with leases, timeouts and late-result
      discard; stand-ins behind four controls; OVD records, raw material with streamed encryption and
      purge by key destruction, `SourceDocumentVerifier`; onboarding consents; session orchestration
      (`internal/domain/onboarding`) for INITIAL and CDD_REFRESH, with the hard-gate short-circuit,
      insufficient evidence, manual review, re-score, cancellation and expiry.
- [x] P1.4 Gates, scoring stub, policy — onboarding gate catalogue; `ScoringEngine` contract and
      deterministic `score-stub-v0` with keyed input hash; YAML policy under a JSON Schema, frozen per
      session; pure `Decide` and `Resolve`; decisions superseded, never edited.
- [x] P1.5 Identity Block and holder biometric reference — encrypted, versioned blocks with an
      institution-scoped lookup index and fingerprints; lifecycle cascades; consent-gated biometric
      references destroyed on withdrawal. *Orchestrated enrollment is carried* (needs the liveness
      contract, P1.12; proposed move to Gate 1B).
- [x] Gate 1A evidence — `internal/e2e` (E2E-01 1A variant, reproducibility, fixture catalogue,
      stand-in control, PII scans), forbidden-endpoint check.

**Sprint 1.2 is complete** (twelve batches, `7e79cae` … `5c54417` and batch 12). Review and
retrospective are in `docs/phase-1/sprint-1.2-plan.md`.

- [x] Sprint 1.3, Gate 1A closure (batches 1–6, and batch 7 up to the push), on
      `feature/phase-1a-sprint-1.3-gate-closure`, **not pushed**:
  - signed audit checkpoints (§30.20)
  - the tenant API for Phase 1A (19 routes from one route table) and the BOLA suite generated from it
  - T-FR-04 low-quality retries and provider exhaustion
  - runtime wiring: `internal/service` assembles the system, and the gateway runs the outbox relay, the
    check workers and eleven sweeps. A dev-only `cmd/api-gateway-dev` wires the stand-ins.
  - a secret scan and a captured-log scan, in CI and in `verify.sh`

  Review and retrospective are in `docs/phase-1/sprint-1.3-plan.md`.
- [x] System run (2026-09-18): a fresh database, the real gateway and `trustctl`, two banks, 69 checks
      over HTTP, all passing after two fixes (a document-source timeout that dropped the connection, and
      `LOG_LEVEL` never being applied). Details in `docs/phase-1/sprint-1.3-plan.md`, System Run.
- [x] Sprint 1.3 batch 8 (2026-09-18): concurrent duplicate onboarding.
  - Subject reservation at the duplicate check, before deciding and before a reviewer's VERIFIED.
  - Release on discard, as a database rule (migration 000016).
  - Four duplicate kinds, routed to review in 1A.
  - System run re-done on a fresh database: 54 of 54 checks.
- [x] Sprint 1.3 batch 9 (2026-09-18): `verify.sh` and CI fail on a skipped test as well as a failed one
      (`scripts/go-test.sh`), so the gate's evidence cannot silently skip.
- [x] **Gate 1A — PASSED 2026-09-18** by the product owner's explicit acceptance. All 9 items met
      (`docs/phase-1/gate-1a-record.md`). Phase 1A merged to `main` through PR #3–#6.
- Phase 1B addition, designed and not built: KYC change propagation (epic P1.14,
  `docs/phase-1/18-kyc-change-propagation.md`, ADR-026 proposed, OD-18 to OD-22 open).
- Decided: orchestrated holder biometric enrollment is Gate 1B (with P1.12). Before P1.12, ask for the
  current liveness engine path.

## Phase 1B — Implementation Progress

Sprint plan: `docs/phase-1/sprint-1.4-plan.md` (Phase 1B at a glance: Sprints 1.4–1.8).

- [x] Sprint 1.4 — P1.6 trust registry and signing agents (7 batches), complete locally 2026-09-18.
      Branch `feature/phase-1b-sprint-1.4-trust-registry`, **not yet pushed**: its Definition of Done
      waits on CI. Review and retrospective are in the sprint plan.
  - [x] Batch 1: registry log (hash-chained, signed entries) and signed checkpoints.
  - [x] Batch 2: root of trust (offline `trust_root` certifies the `registry_ops` key, windows by `log_seq`).
  - [x] Batch 3: signing agent (mTLS, per-context schemas, rate limits, hash-chained signing log).
  - [x] Batch 4a: institution lifecycle through the registry (nonce-bound PoP; `institutions` projected
        from the log).
  - [x] Batch 4b: governance API on the designed `/api/v1/admin/institutions…` paths (platform tenant
        only); registry entries and checkpoint reads for every tenant. The gateway requires the trust
        agent when a registry is configured. `verify.sh` green: 560 + 35 tests.
  - [x] Batch 5a: signing-key lifecycle in the domain.
        - Register with PoP + admin co-signature + continuity + nonce.
        - Activate (predecessor → RETIRING in the same unit), retire sweep, revoke and compromise.
        - Institution revocation cascades to its keys.
        - `signing_keys` projection (migration 000019), rebuilt and re-verified from the log by
          `trust.Project`.
        - `verify.sh` green: 574 + 35 tests. 22 mutations, all caught.
  - [x] Batch 5b: key API and agents.
        - Nonce, key registration and revocation for institutions; activate, reject and compromise for
          governance; any tenant reads a key.
        - Keys served as `GET /api/v1/trust/keys/{key_id}`; the per-institution listing is withdrawn.
        - Agent: multiple key versions, continuity signing, `trustctl agent disable-key`, reload that
          fails closed, keyring name.
        - Retirement sweep in the gateway.
        - `verify.sh` green: 580 + 36 tests. 12 mutations, all caught.
  - [x] Batch 6: signing-log reconciliation (T-SIG-15) and the §21.4 monitoring rule.
        - The agent exports its signing log; the client verifies its chain.
        - `internal/reconcile` checks a trust agent against every registry signature, and an
          institution's agent against every key action in its name.
        - Gateway job `signing-log-reconciliation`; `trustctl registry reconcile`.
        - `registry certify` now signs through the trust agent.
        - `verify.sh` green: 585 + 36 tests. 11 mutations, all caught.
  - [x] Batch 7: drills, docs as built, sprint review and retrospective.
        - `scripts/drills/trust-registry.sh`: the real binaries, two banks through their own agents,
          rotation, compromise, verification, reconciliation and two attacks. 19 checks, all passing.
        - Institution tooling: `trustctl agent prove-admin`, `key register`, `key revoke`.
        - Two defects the drill found are fixed: lineage after a compromise, and the signature order.
  - [x] Batch 8 (2026-09-19): correctness pass against the design, at the product owner's request.
        - Fixed: certificate renewal, weak public keys (security), duplicate key material, rejected
          institutions' pending keys, retryable refusals, the gateway's signer across a `registry_ops`
          rotation.
        - Completed: admin key rotation (§26.2), self-suspension (§30.1), the emergency path recorded
          with its delay modelled, each key's latest-entry hash.
        - Migration 000020. `verify.sh` green: 597 + 36 tests; drill 25/25; 21 mutations.
- [x] Branch pushed 2026-09-19; PR to be opened from the pull/new link (no `gh` CLI on this machine); CI
      result to be confirmed on GitHub.
- [ ] Sprint 1.5 — P1.7 issuance and status lists, P1.8 the isolated verifier (8 batches). Plan:
      `docs/phase-1/sprint-1.5-plan.md`. Branch `feature/phase-1b-sprint-1.5-issuance-verifier`, stacked on
      the Sprint 1.4 branch.
  - [x] Batch 1: credential foundations.
        - Issuance Job and Credential machines (a kernel rule for re-enterable initial states).
        - Migration 000021 with invariant I1 and immutable credentials.
        - The PortableCredential v1 format and the document and evidence commitments.
        - T-SM-11 and T-TR-25 green; `verify.sh` 606 + 36.
  - [x] Batch 2: signing through each bank's agent.
        - Agent schemas for credentials and status lists (institution mode) and issuance receipts
          (trust mode). An institution agent is bound to its environment.
        - `INSTITUTION_AGENTS` routing, each connection pinned to that agent's certificate.
        - The status-list format and codec; receipts bound to their registry.
        - `verify.sh` 613 + 36; drill 25/25; 12 mutations caught.
  - [x] Batch 3: receipts.
        - The registry logs a credential only after verifying its issuer's signature under an ACTIVE
          `credential_signing` key, and returns a `trust_log`-signed receipt naming the position.
        - Replays return the same receipt. The projection re-checks every `CREDENTIAL_LOGGED`, and the
          trust agent's receipts are reconciled.
        - Migration 000022. `verify.sh` 621 + 37; 19 mutations caught.
  - [x] Batch 4: the issuance pipeline.
        - The policy `issuance` section.
        - Request, assembly (commitments, encrypted disclosures, random status index, §14.4 validity),
          signing in the bank's own agent, receipt and completion. A leased worker with backoff.
        - Failures leave no credential and keep orphan signature digests; cancellation follows the block.
        - T-FR-08…10 green; an end-to-end issuance over mTLS. `verify.sh` 638 + 38;
          drill 25/25; 30 of 31 mutations caught (one layered survivor).
  - [x] Batch 5: credential status and lists.
        - Issuer suspend, reinstate and revoke; expiry; block cascades to credentials (with the archive
          guard).
        - Status lists published on change and on a 15-minute heartbeat: signed in the bank's agent,
          anchored as `STATUS_LIST_PUBLISHED`.
        - Migration 000023. `verify.sh` 651 + 38; drill 25/25; 28 of 31 mutations caught (three layered).
  - [x] Batch 6: API and receipt reconciliation.
        - Credential and issuance-job routes for the issuer, and the whole-list status route for every
          tenant; the BOLA suite covers them.
        - Institution reconciliation of credential and status-list signatures (T-SIG-15 complete).
        - `verify.sh` 656 + 38; drill 25/25; 12 mutations caught.
  - [x] Batch 7: the isolated verifier.
        - `internal/snapshot` (plain values) and `internal/verifier` (V1–V10, status, validity), with no
          domain or database reachable (T-SIG-16).
        - `trust.SnapshotProvider` builds snapshots from the verified registry.
        - T-SIG-02…12 green, plus integration tests on real issuance, revocation, rotation and compromise.
        - `verify.sh` 674 + 38; drill 25/25; 37 of 42 mutations caught (five equivalent or layered).
  - [x] Batch 8: drills, docs, and the pass against the design.
        - `scripts/drills/issuance.sh`: the real binaries. Bank A issues through its agent; Bank B verifies
          from outside with `trustctl credential verify` over the registry's API. Rotation, CDD refresh,
          compromise (SUSPECT) and revocation each change the verdict. 23 checks.
        - The pass found five gaps in committed code, all built:
          - `agent_counter` stored;
          - a 422 for an institution's request;
          - assembly's own budget and the 24 h retry budget;
          - §30.10's holder-reference cascade: a revoked reference revokes bound credentials, and a closed
            block keeps a reference its credentials need (migration 000024).
        - `verify.sh` 683 + 38; drills 25/25 and 23/23; 25 of 27 mutations caught (two equivalent or layered).
        - Deferred with reasons (review in the plan): notices to reliers and authorization invalidation
          (Sprint 1.6–1.7), an issuer cancel route (design decision), re-issuance on holder re-enrollment
          (no re-enrollment path yet), `ukyc_verifier`'s own login (Sprint 1.6).
- [ ] Open the Sprint 1.4 and 1.5 PRs (1.5 is stacked on 1.4) and get CI green.
- [x] Sprint 1.6 — P1.9 (holder channel, consent and authorization) and P1.10 (transfer, holder
      verification and delivery), 10 batches. Plan: `docs/phase-1/sprint-1.6-plan.md`. Branch
      `feature/phase-1b-sprint-1.6-transfer`, stacked on the Sprint 1.5 branch. Includes the stand-in
      minimum of P1.12's orchestrated enrollment (product owner, 2026-09-19). Before the rest of P1.12
      (liveness adapter, Sprint 1.8), ask the product owner for the liveness engine's current path.
  - [x] Batch 1: foundations. Transfer, token, authorization and delivery machines; consent's transfer
        rows (GRANTED re-enterable). Migration 000025. `verify.sh` 692 + 38; drills 23/23 and 25/25;
        12 SQL mutations caught.
  - [x] Batch 2: stand-in holder enrollment at initial KYC, so credentials are bound. `verify.sh`
        696 + 39; drills 23/23 and 25/25; 7 of 8 mutations caught, the survivor's redundant check removed.
  - [x] Batch 3: codes, holder sessions, the relier's request and projection, share codes, selection, and
        the holder channel's cookie, headers and redemption limit (migration 000026). The transfer's
        records are the platform tenant's. `verify.sh` 709 + 39; 30 of 33 mutations caught.
  - [x] Batch 4: validation. The isolated verifier runs over a snapshot read through the `ukyc_verifier`
        role (`SET ROLE` pool — this closes Sprint 1.5's deferral), then status, validity and assurance;
        `CREDENTIAL_AUTHENTICITY` and `CREDENTIAL_VALIDITY` evidence bound to the transfer (migration
        000027); UNKNOWN retried, then `INCONCLUSIVE`; the consent artefact drafted REQUESTED with the
        digest of the text the holder will be shown. `verify.sh` 716 + 39; drills 23/23 and 25/25;
        12 of 14 mutations caught.
  - [x] Batch 5: consent and the holder page. The platform's own text, re-rendered and checked against
        the digest the artefact committed to; confirm, decline and (for a verified holder) revoke;
        `X-UKYC-Holder-CSRF` on every holder change; a transfer's end carries its consent with it; a
        development holder page at `/holder/`, dev only, on the platform origin. `verify.sh` 727 + 39;
        drills 23/23 and 25/25; 22 of 22 mutations caught.
  - [x] Batch 6: holder verification. One challenge, one capture, evaluated for liveness and — only on
        PASS — matched 1:1 against the issuer's reference, opened under `HOLDER_MATCH` and wiped; the
        §18.2 outcome matrix, HG-CAPTURE, three attempts and the lineage lock; `HOLDER_VERIFIED` and
        consent `GRANTED` in one unit. Provider Contract v1's platform side, with stand-ins for dev and
        for tests. `verify.sh` 740 + 42; drills 23/23 and 25/25; 30 of 31 mutations caught.
  - [x] Batch 7a: pre-disclosure. The relier's own `relying` policy section (accepted issuers per
        purpose, provider classes, reliance basis, status freshness); a pure `PRE_DISCLOSURE` decision
        recorded in the platform's tenant for the relier (migration 000028); `POLICY_REJECTED` carries
        the relier's own reasons. `verify.sh` 746 + 42; 15 of 15 mutations caught.
  - [x] Batch 7b: authorization and the presentation receipt. §15.7's re-checks in the authorizing
        transaction; authorization ISSUED, consent CONSUMED by it, evidence spent, transfer AUTHORIZED —
        one unit; a presentation receipt signed by the platform's `presentation_binding` key in the
        trust agent, under a schema the agent checks. `verify.sh` 750 + 42; drills 23/23 and 25/25;
        12 of 14 mutations caught.
  - [x] Batch 8: delivery. Claims opened from the issuer's disclosures under `MATERIALIZATION` and
        re-sealed under the relier's own key (migration 000029); EP6 at release, including the same
        §15.7 re-check; a second retrieval reads the relier's copy; withdrawal after use; expiry; and a
        sweep that ends open deliveries whose credential or institutions no longer stand behind them.
        `verify.sh` 758 + 42; drills 23/23 and 25/25; 20 of 24 mutations caught.
  - [x] Batch 9: API and security. Group F (`GET /api/v1/consents/{consent_id}`), which tells a relier
        nothing before its holder is verified; the projection tested over every terminal; issuer
        blindness across events, audit, evidence, consents, credentials and delivered claims; Valkey
        down fails code redemption closed and nothing else. `verify.sh` 763 + 42; 8 of 8 mutations caught.
  - [x] Batch 10: drill, docs, review. `scripts/drills/transfer.sh` (32 checks) runs the whole path with
        the real binaries and the platform's own timers, and `trustctl delivery verify` gives a relier
        the tool to check what it receives. The drill found three defects, each fixed with a test: a
        challenge before a consent existed (500), an authorization left standing when its credential was
        revoked before the delivery was created (§30.14's own row), and the re-check turning the
        platform's own staleness into a verdict. `verify.sh` 766 + 42; drills 23/23, 25/25 and 32/32.
- [x] **Sprint 1.6 complete (2026-09-26)** — review, design pass and retrospective in
      `docs/phase-1/sprint-1.6-plan.md`. A person verified once at Bank A can be accepted by Bank B,
      with the holder in the middle and neither bank learning what it should not.
- [x] Sprint 1.7 — P1.11 (reuse onboarding and the reliance graph), 7 batches. Plan:
      `docs/phase-1/sprint-1.7-plan.md`. Branch `feature/phase-1b-sprint-1.7-reliance`, stacked on the
      Sprint 1.6 branch.
  - [x] Batch 1: foundations. The Reliance Link machine (§30.11; the Phase 5 states reserved, not built)
        and the opaque `issuer_lineage_ref` as a keyed digest with its preimage pinned. Migration 000030:
        `reliance_links` (one per relier block and issuer lineage), `reliance_link_basis` (append-only,
        with invariant I11 as a trigger — a basis needs a DELIVERED transfer addressed to this
        institution and a VERIFIED reuse session of its own), `reliance_link_events`, the platform's
        router mapping and `institution_notices`. `testenv.Delivered` drives a whole transfer for what is
        built on one. `verify.sh` 774 + 42; 17 of 17 mutations caught, four of them after the tests
        were strengthened (an extra machine row, the unpinned derivation, the trigger conditions no case
        reached, and the rewritable provenance).
  - [x] Batch 2: reuse intake. `ONBOARDING_REUSE`/`CLAIMS` sessions on a collected delivery (§30.4's
        preconditions in the inserting transaction, one live session per delivery, a block whose origin
        says it was not verified here), the `CREDENTIAL_REUSE_INTAKE` check in `internal/domain/reuse`
        with `HG-REUSE-INTAKE`, and the relier-side checks moved into the isolated verifier so
        `trustctl delivery verify` runs the same code. The `reuse_onboarding` policy section (moved
        forward from batch 3, since a session freezes a check plan) and per-session-type required
        features. Migration 000031. A verified reuse decision waits at `DECISION_MADE` for batch 3's
        effects. `verify.sh` 784 + 42; 19 of 19 mutations caught, four after the tests were
        strengthened.
  - [x] Batch 3: link creation. A verified reuse session activates the relier's block with the claims the
        holder disclosed and writes one reliance link — its basis and the router mapping — in the same
        unit as the session's move to `VERIFIED`, after that move, because the I11 trigger refuses a basis
        before it. A later presentation of the same lineage appends a basis and extends the reliance
        (`LINK_ONLY` sessions, which link a customer the relier already holds and touch no block); an
        `EXPIRED` link is renewed; a suspended or revoked one stops the session until the relier clears
        it. Migration 000032 (a version rests on documents **or** evidence) and the `link_only` policy
        context. Open question for the design pass: the lookup index is not comparable across block
        origins, so a duplicate can exist between a direct and a reuse block. `verify.sh` 791 + 42;
        19 of 19 mutations caught, five after the tests were strengthened.
  - [x] Batch 4: notices and routing. A platform consumer of the issuer's outbox resolves a lineage
        through the router's own mapping and writes a coarse notice into each relier's tenant — the
        recipient's own link, a notice type and a reason class, never the issuer's own reason code or
        records — and applies §8.4's default action: suspend on a revocation or suspension upstream,
        nothing on a supersession, suspend what a compromised key signed inside its window. A
        reinstatement clears only a suspension the router itself made, which needed §30.11's reinstate
        row to admit `SYS:router` (recorded in the design as built). Migration 000033: a notice names the
        event it came from, so a redelivered message writes nothing. `GET /api/v1/notices` and
        `POST /api/v1/notices/{id}/acknowledge`, both in the BOLA suite. `verify.sh` 801 + 42; 18 of 18
        mutations caught.
  - [x] Batch 5: the relier's own links (G1, G2 and the lifecycle with reasons, all scoped to its own
        block and its own link), the link's append-only history, retention and de-routing at the ends,
        and the holder's own consent history (G5) with the challenge that suspends a link. §8.3's
        visibility matrix as tests. `verify.sh` 806 + 42; 12 of 12 mutations caught.
  - [x] Batch 7: drill, docs, review. `scripts/drills/reuse.sh` (55 checks with the real binaries) runs
        the whole of it: Bank B onboards on a delivery, the link exists and Bank A cannot see it, the
        holder reads their own consent history and challenges a link, Bank A's revocation arrives as a
        notice, and the withdrawal ends the reliance. The drill found three faults no unit test could:
        the service never drove reuse sessions at all (its sweeper knew only the full onboarding's
        states), the issuance drill's policy edit broke on the new section, and a one-second wait for the
        signing agent was too short on a cold binary. Docs as built. `verify.sh` 810 + 42; drills 25/25,
        23/23, 32/32 and 55/55.
  - [x] Batch 6: ends. A withdrawn consent or a closed (or revoked) relier block moves the links to
        `RETENTION_ONLY` with a retention date and stops routing to them; a suspended block leaves them
        alone. Withdrawal is routed like every other notice, so the holder's request learns nothing about
        who relied. The sweeps expire links past their validity and close them past their retention, per
        tenant. `verify.sh` 810 + 42; 11 mutations, 10 killed and one equivalent (the machine refuses what
        it would have allowed).

- [x] **Sprint 1.7 complete (2026-09-29)** — review, design pass and retrospective in
      `docs/phase-1/sprint-1.7-plan.md`. Bank B can onboard its customer on a delivery it received, and
      the reliance that results is Bank B's own record: Bank A never learns of it, the holder can see and
      challenge it, and nothing about it is ever deleted. Open question for the design: a block onboarded
      by reuse has no document, so its lookup index is not comparable with a directly onboarded block's,
      and a duplicate can exist between the two origins.

- [x] Sprint 1.8 — P1.14 (KYC change propagation), 7 batches, complete 2026-10-02. Plan, review, design
      pass and retrospective: `docs/phase-1/sprint-1.8-plan.md`.
      Branch `feature/phase-1b-sprint-1.8-change-propagation`, stacked on the Sprint 1.7 branch. P1.12
      (liveness) is deliberately not in it: the product owner holds the current engine elsewhere and asked
      to be consulted first.
  - [x] Batch 1 — foundations. The change (§D), propagation (§E) and notification (§F) machines in the
        conformance suite, and migration 000034: `credentials.lineage_seq` with a database-enforced
        lineage order that rests on no clock, `kyc_changes` with one open change per block,
        `change_propagations` (one per source event), append-only `propagation_dependents` where a
        dependent left out must say why, `change_notifications` and `dependent_states`. 29 mutants, all
        killed; three found real gaps in the tests. `verify.sh` green (817 + 42).
  - [x] Batch 2 — the issuer's change. `POST /api/v1/identity-blocks/{block_id}/changes` and its read; a
        new `kyc_change` policy section (the types an institution records, the claims each may touch, a
        rate limit); the change-scoped CDD refresh; a consumer of the institution's own outbox that
        follows the session's end and the block's new version in either order; and the three ends —
        rejected, not re-verified, and no credential to re-issue. 20 mutants, 17 killed and 3 recorded as
        covered by a second mechanism. `verify.sh` green (835 + 42).
  - [x] Batch 3 — re-issuance and the hand-off. The change requests a successor for every lineage it
        touched, records what it replaces before the job exists, and ends at `NEW_CREDENTIAL_ISSUED` with
        `KYCIdentityChanged` — lineage, sequence numbers, class and claim names, never a value. Material
        changes revoke the predecessor as the version is appended; non-material ones supersede it when the
        successor exists. A failed re-issuance carries the job's own reason and is the issuer's to retry.
        Migration 000035 makes one-job-per-block-version apply to *live* jobs, without which §D.2's retry
        row could not exist. 16 mutants, 14 killed, 2 recorded as equivalent. `verify.sh` green (844 + 42).
  - [x] Batch 4 — impact analysis. The platform's propagation, started by the hand-off and by credential
        status events, resolving the lineage through the router's mapping in the platform's tenant alone.
        Every dependent considered is recorded with its eligibility reason (§G.1); notices carry names
        intersected with what each relier was disclosed; a newer change supersedes an older unanswered
        notification and leaves an answered one alone. T-KC-14 looks for any of it in the issuer's tenant
        and finds nothing. Found and fixed a wiring clash from batch 3 (two consumers of one topic, the
        second replacing the first). 22 mutants, 21 killed; the survivor is recorded as a test.
        `verify.sh` green (856 + 42).
  - [x] Batch 5 — the relier's inbox. Dispatch as writing the inbox (a pull, as notices are), the
        acknowledgement window opening when the news becomes readable, `GET /api/v1/change-notifications`
        in sequence order, the first read recording delivery, and `POST …/acknowledge` with an outcome and
        a lineage position — only `APPLIED` moving `dependent_states`, under `GREATEST`. Found and fixed
        two real gaps: a propagation that failed after its record was committed was never resumed, and the
        test drain helper swallowed handler failures. 31 mutants, 18 killed, 5 masked by a second
        mechanism, 2 carried to batch 6 (reachable only once a notice can expire). `verify.sh` green
        (872 + 42).
  - **Development database reset (2026-10-01, with the product owner's agreement):** the local Postgres
        held 3.8M outbox rows, 4.7M audit records and 3.9M domain events from hundreds of test runs, and
        the suite under `-race` had grown past forty minutes without finishing. Dropped, re-bootstrapped
        from `scripts/db-bootstrap.sql` and re-migrated to version 35; the suite is back to about two
        minutes. Worth repeating when it slows again — nothing in that database is anything but test
        residue.
  - [x] Batch 6 — retrieval and the ends. The holder's standing `UPDATE_DELIVERY` permission (its own
        consent, drafted beside the disclosure, shown on its own page, bound to it by digest, never
        consumed — migration 000036); `POST /api/v1/change-notifications/{id}/retrieve` with every release
        re-check and the lineage-continuity check, delivering into the relier's own custody (migration
        000037); the acknowledgement window closing itself, the stale report, and late answers still
        counting. Resolved a tension between §8.4 and §C.3: a link the platform suspended for an upstream
        revocation is still offered — and may collect — the successor, while one its own relier suspended
        is not. Fixed two test-helper bugs: the drains were three competing workers rather than one
        chained consumer set. 20 mutants, 18 killed; the survivor is unreachable while migration 000034
        holds the lineage's order. `verify.sh` green (884 + 42).
  - [x] Batch 7 — drill, docs, review. `scripts/drills/change.sh` (92 checks) with the real binaries: the
        standing permission, the change, the successor, the notice, the collection, `trustctl update
        verify`, the acknowledgement, a relier that never answers, and a withdrawn permission. T-KC-12 (a
        presentation in flight fails closed, with no status oracle) and T-KC-15 (a stop between the
        successor and the propagation loses nothing). The drill found five things the tests could not,
        including an example policy that cannot record a change and a 409 whose reason code was the
        generic `VERSION_MISMATCH`. Docs as built: README, 12 §34.2 group H. `verify.sh` green (886 + 42).

**Sprint 1.8 complete (2026-10-02).** A customer's verified information can change after it has been
verified, signed and relied upon, and the change reaches the institutions that relied on it without any
record being rewritten. Deferred from this sprint and recorded here rather than silently dropped:
§C.2's duplicate-onboarding routing to a change (with T-KC-17), §E's `run_no` operator re-run of a failed
propagation, and §G.4's relier-side KYC change on the relier's *own* block — each is its own decision
under its own policy, and none is needed for the goal above. Phase 1's non-material change branch is
unreachable until a provider yields a claim that can change without changing identity (recorded as a test).

- [x] Sprint 1.9 — P1.13 (failure suite, end-to-end runs, threat walk-through, Gate 1B), 7 batches.
      Plan: `docs/phase-1/sprint-1.9-plan.md`. Branch `feature/phase-1b-sprint-1.9-gate-1b`, stacked on
      the Sprint 1.8 branch.
  - [x] Batch 1 — the remaining failure paths, and the failure matrix as a check.
        - `internal/designcheck` reads §39's `| F… |` rows and resolves each row's named test against
          the source, so the document's claim of coverage is checked rather than asserted. It also
          refuses a gap in the F numbering, requires every `T-FR-*` in §42 to appear in the matrix, and
          makes a row covered outside this module state its reason (only F38, Phase 0's `/healthz`).
        - It named 25 of 40 rows on the first run. Twenty-three had a test that asserted exactly what
          the row claims and had never been labelled — the whole T-TR series — now labelled in place.
        - F18 (T-TR-05), a credential presented after its validity, had a state, a reason code and no
          test. `ValidatorOptions` gained the clock the verifier already carried, and `testenv` can
          issue a credential whose life is short enough to expire inside the verifier's own freshness
          bounds.
        - F6 (T-FR-06), a scoring engine that fails, worked as designed except that **§39's stated
          recovery could not be performed**: the re-score guard needs new evidence, and beneath it both
          `Scorer.RecordIn` and `score_results_input_unique` treated an engine fault as the permanent
          answer for that input. `scoring.EngineFaultReasons()` draws the missing distinction — a result
          that is a function of its input versus one that is not — and migration 000038 narrows the
          index to match, refusing on the way down rather than choosing which result to discard.
        - `verify.sh` green: 892 + 42. Seven mutants, all killed; the migration mutated in the live
          database, where Postgres refused the old index itself.

  - [x] Batch 2 — **E2E-02**, reuse at Bank B, with assertions A–F defined in `15 §42.12.1` (the row had
        referenced them from the start and the package never said what they were). Four mutants written to
        let the flow complete and break one letter; three killed, one survived — and the survivor is the
        finding: **no Phase 1B credential can carry more than one disclosable claim**, because a block is
        built from `ovd.Claims`, which has no name or date of birth. Minimal disclosure is built and
        unit-tested and has never been demonstrated end to end (**R-23**). Assertion D now fails the day a
        credential carries more.
  - [x] Batch 3 — **E2E-03**, key compromise. Two credentials under one key with the window between them:
        the earlier verifies VALID throughout, the later becomes INVALID (COMPROMISE_WINDOW), only the
        later reliance is suspended, and both reliers are told with their own class. A compromised key
        cannot vouch for its successor — which is why Flow D's recovery is an *emergency* registration.
  - [x] Batch 4 — **E2E-04** (a live impostor gets nothing, tells the relier nothing, leaves the
        credential untouched, and closes the lineage after five tries) and **E2E-05** (the false
        reliance). Found and built: a holder's challenge suspended the link and **told the relier
        nothing**. Flow F's third trigger does not exist and is recorded (**R-24**).
  - [x] Batch 5 — **E2E-06** (a material change reaches the relier and rewrites nothing: the
        predecessor's signed bytes and Bank B's decision are compared before and after) and **E2E-07**
        (withdrawal ends the reliance and keeps what was delivered).
  - [x] Batch 6 — the threat walk-through: all 45 TH rows marked against the code in `14 §40.4`,
        **31 implemented, 14 partial, none silently deferred**, each partial naming what is missing and
        its phase. `designcheck/threatwalk_test.go` keeps them marked. TH-01 and TH-19 read as implemented
        and were partial. The privacy claims were walked too: **§41.7's retention schedule names
        configuration that does not exist**, and now says so.
  - [x] Batch 7 — `gate-1b-record.md`, the documents corrected to as-built, the sprint review and the
        retrospective. The five drills were run rather than assumed, and one failed: the reuse drill's
        check on the holder's consent history had been stale since Sprint 1.8, which added the standing
        `UPDATE_DELIVERY` consent beside the disclosure — two consent rows per transfer, the newest
        first, and the drill was reading `consents[0]`. The behaviour is right and the drill was not;
        it now selects by type and covers the standing permission, 57 checks. All five green:
        trust-registry 25, issuance 23, transfer 32, reuse 57, change 92.

**Sprint 1.9 complete (2026-10-02).** Phase 1B is built. What this gate establishes: a person verified
once by Bank A can be accepted by Bank B without being verified again from scratch — the holder consenting
to a page the platform rendered and proving they are the holder in one capture, Bank B verifying Bank A's
signature for itself from bytes and a registry snapshot, Bank B making its own decision under its own
policy, and **Bank A never learning that Bank B relied on it.** When the facts change the change reaches
Bank B and nothing written before is rewritten; when a key is compromised the damage is bounded to a
window of log positions and history survives it; when the holder withdraws, the reliance ends and what was
already delivered stays. Open items are listed in the gate record rather than left to be discovered.

## Phase 2 — Planning Status

**Phase 2 is UNLOCKED — Gate 1B passed 2026-10-02 — and in progress.** The planning package: `docs/phase-2/README.md`, `requirements-architecture.md` and `backlog.md`
(nine epics, 28 features, a draft Gate 2 checklist). This follows the precedent of Phase 1, whose whole
package was written while Phase 0's gate was open and implemented only after acceptance.

- [x] Phase 2 requirements and architecture — nine epics, each with what it touches, what must hold
      afterwards, and the decision it needs. Four roadmap bullets are already **done in Phase 1** and
      recorded as such so they are not rebuilt: secrets hygiene, the PII-scrubbing log boundary,
      correctness-level rate limiting, and envelope encryption at rest.
- [x] Phase 2 backlog and draft Gate 2 checklist.
- [ ] Open decisions **OD-23** (OpenBao namespace or key paths), **OD-24** (webhook signing key
      purpose), **OD-25** (does a device key replace or add to the holder's biometric check — it changes
      §18.2's outcome matrix), **OD-26** (extend the signed-document stand-in so minimal disclosure can
      be shown end to end, or accept unit-test evidence — R-23). Each is needed before its own epic, not
      all up front.
- [ ] Sprint 2.1 plan — written once the gate is accepted. Proposed first sprint: P2.7 observability,
      P2.8 scoring properties and the test-suite split, because all three touch everything lightly, none
      waits on an open decision, and tracing should land before the epics that would otherwise be
      instrumented twice.

## Phase 2 — Implementation Progress

Branch `feature/phase-2-sprint-2.1-hardening`. Run under the compressed discipline recorded in the
Decisions Log: `scripts/check.sh` per batch, `verify.sh` once a day, mutation only on
security-critical decisions, no long-form sprint plans.

- [x] **The test-suite split.** `scripts/check.sh` is the per-batch check: the packages that actually
      changed (detected from `git status`, or named, or `--all`), gofmt, vet, and tests without the
      race detector. **Two packages in 1.7 seconds**, against `verify.sh`'s ten-plus minutes — and
      217 tests across the six packages that decide under a policy in well under a minute. It says
      plainly that it is not `verify.sh`, which stays the gate and still runs before a commit that
      closes a day's work. Done first because it pays back every batch after it.
- [x] **P2.8 scoring properties.** Seven properties, stated against `score-stub-v0` so they hold a
      real engine to account in Phase 3 rather than being written to fit it:
      - **No score overrules a hard gate** — asserted over every hard gate, every non-PASS result and
        a perfect score of 1000. If a number could overrule a hard gate, every other control would be
        advisory.
      - **No engine output escapes the contract** — the general form of "penalties respect their
        caps". Nine ways an engine can misbehave (score above the ceiling, negative, GENERATED with
        no number, another model's version, another schema, ERRORED carrying a score, ERRORED with no
        reason, a status that is not a status, nothing at all) all become ERRORED with a reason. The
        engine is the part most likely to be replaced or got wrong, so it is not trusted.
      - Every engine failure becomes a result, not an error; every decision carries a rule and its
        reasons; deciding twice gives the same answer; the stub stays in bounds over 300 randomised
        inputs; and **no float can enter a feature value** — integers in parts per million make NaN
        and infinity unrepresentable rather than merely rejected.
- [x] **P2.6 policy engine v2.**
      - **Configurable outcome precedence.** When two signals disagree, policy v1 always took the
        severest — so a customer whose liveness was blurry (`LOW_QUALITY` → REJECTED) was rejected
        even though another check was merely unavailable (`PROVIDER_UNAVAILABLE` → MANUAL_REVIEW). An
        institution may reasonably prefer the opposite, and now says so. A declared precedence must
        rank **every** outcome: a partial ranking leaves a conflict to be settled by accident.
        Absent, behaviour is exactly policy v1's, and the test asserts both directions — a
        configurable precedence that cannot change the outcome is not configurable.
      - **Weight validation at load.** Weights are parts per million summing to 1,000,000 — integers
        for the same reason feature values are, which also makes a NaN or infinite weight
        unrepresentable. A weight on a feature the schema does not have, a negative or fractional
        weight, or a set that does not sum to one is **refused at load**, so the gateway does not
        start on it. `scoring.SchemaFor` lets the policy validate against a model's schema without
        importing an engine. Nothing scores with the weights yet — §27.7 forbids giving the stub any
        — which is the point: a weight set that is wrong is refused when it is written rather than
        discovered when a model is trained on it.
      - Seven new negative cases in `TestMalformedPoliciesAreRefused`, each confirmed to run.
- [x] **P2.1 OpenBao Transit custody.** OpenBao 2.0 installed natively (no Docker needed);
      `scripts/bao-dev.sh` starts a development server, enables transit and prints the two variables
      the tests need.
      - **The key is never read.** `keyprovider.TransitProvider` wraps and unwraps a data key *inside*
        OpenBao, so the gateway's process never holds the key that protects a customer's claims and a
        dump of the machine yields nothing that opens them. Setting `BAO_ADDR` chooses it; **`ENV=prod`
        now requires it**, so a production gateway cannot silently fall back to a directory of files.
      - **The shared guard.** Authorization, the rate limit and the audit record are not the key
        store's business, so they were extracted into `keyprovider/guard.go` and both providers use
        them. A second provider carrying its own copy of the §22.7 purpose table would be a second
        place for it to be wrong, and the two would drift the first time one changed. The extraction is
        proved behaviour-preserving by the 30 existing keyring tests passing unchanged.
      - **Derived keys, not transit's `associated_data`.** Probing OpenBao first showed that `rewrap`
        **ignores** associated data: a rotation would have produced ciphertext nobody could ever open
        again. Keys are therefore created *derived*, with the derivation context being the same tuple
        the local keyring puts in its wrap AAD — data-key id, owner, purpose — which `rewrap` carries
        correctly. The binding is then enforced by the key store rather than by us.
      - **Nine mutants on key custody, all killed** — and the sweep earned its keep. Two survived at
        first, and the reason was that two of my own test cases were **passing for the wrong reason**:
        they moved the transit key name along with the field, so the *key* refused the unwrap and the
        binding was never exercised. Fixing them exposed a real attack: an attacker who can rewrite a
        stored row relabels it as their own institution's — which satisfies `ownKeysOnly`, because that
        compares the authorization against the row — while leaving it pointed at the victim's key. The
        key name cannot refuse that; it *is* the victim's key. Only the derivation binding does. Both
        that and the purpose-relabelling variant are now asserted, with the presenter named per case.
      - **A new secret shape.** The scanner gained an OpenBao/Vault token detector (14 detectors now,
        from 12): a token in the tree would open every institution's key-encryption keys at once.
        `BAO_TOKEN` is read from the environment and never logged or stringified.
- [~] **P2.4 WebAuthn holder binding — the adapter.** `internal/devicekey` over `go-webauthn`
      v0.18.2: begin/finish registration and assertion, kept free of the domain, the database and the
      HTTP layer by its own depguard rule, for the same reason the verifier is — a protocol adapter
      that can reach the domain stops being checkable on its own.
      - **What a key is bound to.** A credential *lineage*, not a person. The platform has no
        person-level identity by design and inventing one here would undo that. The key's identifier
        never leaves the platform either: a relier is told the method held, not which key held it,
        because a key id shared between reliers is exactly the cross-relier correlator the reliance
        design spends its effort avoiding.
      - **OD-25 as built.** User verification is *required* — the device must check the person, not
        merely be present — and the result is checked again after the library returns. The biometric
        capture may be skipped only on that basis.
      - **A software authenticator for the tests** (`authenticator_test.go`): an ES256 key and enough
        CTAP2 encoding to produce responses a real relying party accepts. `go-webauthn` ships no test
        authenticator, and the happy path of an authentication mechanism cannot be left untested —
        but the real value is that it makes the *attacks* testable.
      - **Twelve tests**, including a full round trip, registration and assertion from another origin,
        a replayed assertion, a counter that went backwards, both challenge expiries, and the
        exclusion of an already-registered device.
      - **8 mutants, 7 killed.** The sweep found the epic's most important gap: with *both* the
        requested user verification and the explicit check removed, **every test still passed**,
        because nothing exercised an assertion from a non-verifying device. That is the attack OD-25's
        decision was about — a phone handed over unlocked would have passed as the holder. Now
        asserted. The one survivor is the explicit check alone, which the library's own requirement
        also catches; the pair is proved load-bearing because removing both *does* fail.
      - **Tests that need software are no longer silently skipped.** `verify.sh` starts OpenBao when
        `bao` is installed, and `test-report.py` grew a narrow conditional allowance that reports
        `SKIP (software missing)` with what to install — so "the key-custody tests did not run" can
        never become invisible. The dev variables are in `.env.example`; the token is never committed.
- [x] **P2.4 storage and lifecycle.** `internal/domain/holderdevice` and migration 000039
      (`holder_device_keys`, `holder_device_challenges`), in the platform's own tenant — the holder
      channel is the platform's, and no institution has business reading which devices a person
      holds, least of all the issuer, which must not learn a presentation happened at all.
      - **Two registered machines**, because the schema parity check was right to object: a device
        key is `ACTIVE → REVOKED` and a challenge is `ISSUED → REDEEMED | EXPIRED`, and in this
        system a state change writes its transition, its event and its audit record in one
        transaction. Registering a machine and then driving it with bare `UPDATE`s would have *looked*
        conformant while skipping the audit — so enrolment, revocation, issuing and redeeming all go
        through the applier. A holder's device being revoked is exactly the kind of act someone will
        later need to account for.
      - **The constraint naming convention turned out to be load-bearing.** `<table>_<column>_known`
        is reserved for constraints generated from a machine, so the challenge's `kind` enum was
        renamed to `_kind_is_one_of`: it is a kind, not a state.
      - **A challenge is single use whichever way the answer goes.** The redemption commits before
        the answer is judged, because leaving it live after a wrong answer would give an attacker
        unlimited attempts against one challenge — which is the replay protection it exists to
        provide. Asserted, along with: a new challenge retires the previous one, a registration
        challenge cannot be answered as a proof of an existing key, and a revoked device proves
        nothing while its record stays.
      - **Revocation takes the caller's command id**, like every other operation here, so the caller
        decides what a retry is: the same act twice is idempotent, a different one is refused because
        revoked is terminal. Both asserted. The applier's dedupe found this — the first version
        derived the id from the key and silently deduped a genuinely new revocation.
      - A device registered for one lineage cannot prove another, and cannot be enrolled twice.
        30 tests green across the adapter, the store and the parity suite.
- [x] **P2.4 the binding mechanism.** A proof can be bound to one presentation:
      `BeginAssertionBoundTo` makes the thing being approved *be* the challenge the device signs.
      WebAuthn signs its own structure and not an arbitrary payload, so a receipt cannot be handed to
      an authenticator — but making the receipt's digest the challenge achieves the same end, and a
      signature produced under that challenge is a signature over that receipt and no other.
      Asserted both ways: a proof carries the binding it approved, and a proof of one presentation is
      refused for another. A binding shorter than a digest is refused rather than padded.
      `PresentationReceiptPayload` gained `DeviceBinding`, which names the method and whether the
      person was verified and **not** the key's identifier — a key id shared between reliers would be
      the cross-relier correlator the reliance design works to avoid.
- [x] **P2.4 complete — the holder channel, and the receipt.** Four routes in the contract
      (`device-keys:register`, `device-keys`, `device-assertions:challenge`, `device-assertions`),
      regenerated through oapi-codegen, in the route protection table — so the BOLA suite, which is
      generated from that table, covers them without being told to. Enrolment needs a verified
      holder; a proof is given at `SELECTED`, before the capture.
      - **What the holder approves is the disclosure**, not the platform's bookkeeping: these claims,
        from this credential, to this institution, for this purpose, under this request nonce. That
        is the right thing for a person to be asked, and it has a second virtue — **every field of
        it is in the receipt**, so a relier recomputes the digest from the receipt's own fields and
        compares. Nothing in that check trusts the platform. Asserted by rebuilding it in the test.
      - Migration 000040 records the proof against the transfer, with a constraint that all four
        columns are present or none — a proof with no binding proves nothing in particular, and a
        binding with no proof is a claim nobody made — and another that a device which proved only
        possession can never be stored as a holder binding.
      - `RecordDeviceProof` **checks the binding before storing it**, in constant time: a proof of
        something is not a proof of this, and the platform must not be able to attach a proof of one
        disclosure to another. Refused with `DEVICE_BINDING_MISMATCH`.
      - A presentation with no device carries **no** binding rather than an empty one, so a relier is
        never shown a claim nothing stands behind. Both asserted.
      - Device keys are off until `HOLDER_RP_ID` and the holder origins are configured, because
        WebAuthn is bound to an origin and a guessed one produces passkeys no browser will use. The
        four routes answer `DEPENDENCY_UNAVAILABLE` until then rather than pretending.

**What this changes.** The honest answer to "what stops uKYC itself from impersonating a customer?"
was "the audit chain makes it detectable". For a holder with a device key it is now: the platform can
forge its own record, but not a signature from a key it has never held — and not move such a
signature to another presentation, because the thing being approved *is* the challenge.
- [~] **P2.3 webhook security — built and wired; the registration API remains.**
      - **The rule the package exists to keep: a webhook carries no personal data and no reason
        code.** It says there is something of this kind to collect, names the route to collect it
        from, and nothing else — the thing itself is fetched over the authenticated API, where the
        caller is already authorized and the answer already scoped to them. §8.4 spends its effort
        keeping a notice coarse, and a signed envelope that said more would undo all of it.
        `webhook.CarriesNoPersonalData` is that rule **as a function a test calls**, so the day
        somebody adds a customer reference "to save a round trip", it fails — asserted both on a
        built notification and on what actually went over the wire.
      - **Its own signing purpose** (OD-24): `webhook_signing` over `ukyc/webhook-notification/v1`.
        A presentation-binding or trust-log key is refused as a webhook signer, so one key
        compromise has one consequence. The platform/institution separation test covers it.
      - Signed, with a timestamp and a per-notification nonce, so a receiver can refuse a copy it
        has seen without remembering them forever.
      - **Queued inside the transaction that consumed the event, sent from a worker afterwards.** A
        notification is never lost, and a webhook can never be the reason a state change rolls back:
        the institution can always pull.
      - Exponential capped backoff, and giving up is a **state** — `DEAD_LETTERED` with its reason —
        because "we told them" and "we tried and stopped" are different facts and an operator needs
        the second. A 4xx is a failure like any other: the receiver said no.
      - https only; one endpoint per institution and URL; an endpoint that asked for nothing is sent
        nothing rather than everything; a disabled endpoint keeps its history. `SendDue` is
        tenant-scoped like the gateway's other sweeps — found by a test that sent another test's
        notifications.
      - **The issuer is still not told.** Asserted: a revocation announces to the relier and never to
        the issuer, and a router with no announcer writes the notice exactly as Phase 1 did.
      - **An endpoint is an aggregate; a delivery is a queue.** The parity check refused both tables,
        and the two answers differ. Registering and disabling an endpoint are an institution's own
        configuration decisions that somebody will need to account for, so `webhook_endpoints` has a
        registered machine driven through the applier (migration 000042 keeps its constraint). A
        delivery is attempts, backoff and a dead letter — the same shape as the `outbox` table, which
        has no machine — so giving it one would write an event and an audit record per retry: noise
        about the platform's plumbing rather than a fact about an institution. Its constraint is
        renamed `_state_is_one_of` to say so.
      - Disabling takes the caller's command id: the same act retried is idempotent, a different one
        is refused because disabled is terminal.
      - **A trap in my own tooling, found and closed.** The parity failure was caught by the daily
        `verify.sh` and not the per-batch `check.sh` — twice in a row, for the same reason. The
        migration-to-schema-tests mapping only ran in `check.sh`'s auto-detect mode, and naming
        packages explicitly skipped it silently. A migration's consequences land in a package the
        migration did not change, so `check.sh` now pulls in the schema tests whenever an
        uncommitted migration exists, however the packages were chosen.
- [x] **P2.3 complete — the registration routes and the send job.** `POST`/`GET
      /api/v1/webhook-endpoints` and `POST /api/v1/webhook-endpoints/{id}/disable`, with
      `webhook_endpoint.configure` as an **admin** action: registering one names a URL the platform
      will post to, which is not something an onboarding operator should be able to add.
      - The BOLA suite refused to skip the new object route — it demanded a request body and an
        owned endpoint to ask about, so the route is tested on *ownership* rather than on a missing
        object. That is the suite working as intended, and it is why `testenv` now builds the
        endpoints store.
      - The gateway job `webhook-send` calls `SendDue`, tenant-scoped like the others. It is only
        scheduled where a `webhook_signing` key exists: a notification an institution cannot
        authenticate is one it should ignore, so sending unsigned ones would be worse than sending
        none. The endpoints store is still built without the key, so an institution can register
        where it *would* be told.
      - Go's router cannot take a wildcard followed by `:disable` in one segment, so the action is a
        sub-path — the shape this codebase already uses for an action on an object.
      - **Assembled in the running gateway**, which it was not when this entry was first written.
        The linter caught it: two wiring helpers were unused, meaning the routes existed and nothing
        built the store behind them. The webhook signing key comes from the trust agent the way the
        presentation-binding key does, the endpoints store reaches the API, the deliveries reach the
        `webhook-send` job, and the router is given the announcer so a notice announces itself. Worth
        recording because the note claiming completion was written before any of that was true — the
        exact "reads as done" failure this project keeps catching elsewhere.
- [x] **P2.9 part 1 — an institution's approval for each signature** (OD-17, closing R-21).
      Until now the agent's `Authorization` was metadata the *caller* supplied, and the caller is the
      platform. A compromised platform could ask an institution's agent to sign anything that fitted
      a schema, and the only defence was reconciliation afterwards — detection, not prevention, which
      is exactly what R-21 recorded.
      - **The agent verifies approvals and cannot mint them.** `institution_approval` is the one
        purpose a signing agent never holds, bound to `ukyc/signing-approval/v1` and to nothing else,
        so a credential key cannot mint an approval and an approval key cannot sign a credential. The
        institution keeps the private half where the platform has no connection to it and gives the
        agent only the public half. An approval the agent could mint would be worth nothing, because
        the platform is what asks the agent for signatures — the test that holds this line asserts
        the agent **refuses to sign the approval context at all**.
      - **A window and a budget, not a per-credential signature.** A bank issuing thousands cannot
        approve each one by hand, and pretending otherwise produces a control nobody operates and
        everybody bypasses. What it buys is a bound: a compromised platform can forge only inside a
        window the institution opened, only as many as it allowed, and every one lands in the signing
        log — which now records **which approval** each signature was taken under, so reconciliation
        can ask "under what permission?" and not only "did we issue this?". The field is `omitempty`,
        so existing records' hashes are unchanged.
      - **Verified before the rate limiter, spent after it.** An unapproved caller must not be able to
        exhaust the limit, or refusing it would itself be the denial of service. And an approval is
        not consumed by a request the limiter then refuses: anything failing after the budget is taken
        refunds it, because an allowance counts signatures the agent released, not attempts it
        abandoned.
      - An empty `ApprovalKey` keeps the Phase 1 behaviour and is recorded as the weaker position it
        is. An approval key on a *trust* agent is refused at construction: the platform's own agent
        has no institution standing outside it to grant permission.
- [x] **P2.9 supply-chain scanning.** `govulncheck` and a Trivy image scan in CI, both failing the
      build. A known vulnerability in a dependency is not a finding to triage later: the value of a
      scanner on every push is that the answer arrives while the change is still in somebody's head.
      - **Symbol-level, not module-level**, and the first run shows why. The module tree carries
        GO-2026-5932 in `golang.org/x/crypto`, **fixed in: N/A** — there is no upgrade that resolves
        it, and nothing in this codebase calls it. A module-level scanner would fail every build with
        nothing anyone could do about it, which is exactly the noise that teaches people to ignore a
        scanner. `govulncheck` reports what is reachable, so the answer is "we are affected", not "a
        CVE exists somewhere".
      - The image scan runs against the gateway's own image after it is built, so it covers the base
        image and everything the Dockerfile installs — none of which is Go code and none of which
        `govulncheck` can see.
- [x] **P2.9 reviewer read quotas (TH-21).** A reviewer's read was purpose-bound, role-gated and
      audited, and bounded by nothing: the existing rate limit covers biometric and document keys
      only, so claim reads were unlimited.
      - **It counts customers, not reads.** A reviewer who opens the same file ten times while working
        one case is doing their job; one who opens ten files has done something categorically
        different. Counting reads would hold up the first and barely inconvenience the second.
      - **It counts from the audit chain, not a cache.** The unwrap record is written for every read
        already, so there is no second source of truth to drift — and a quota that resets when a cache
        restarts is a quota an attacker can reset by restarting a cache. The existing `TokenBucket`
        says of itself that it is in-process and per-replica; a privacy ceiling needs more than that.
      - **Enforced in the key provider's guard**, not at the two routes that read claims today, so a
        read path added tomorrow is covered by having been written at all.
      - **Fails closed.** A quota that cannot be counted refuses the read, which is the stance the
        audit write already takes: no record, no key; no count, no key. A control that opens when its
        store is unreachable is one an attacker can turn off by reaching for the store.
      - **Machine paths are not quotaed.** There is no customer behind them to protect, and holding up
        verification because a service read a lot today would be an outage dressed as a privacy
        control.
      - Default 200 customers per 24 hours: a ceiling a working day does not reach and a bulk read
        does. What is *not* built is the other half of TH-21 — anomaly detection notices the reviewer
        reading unusual files in usual numbers, and a ceiling does not.
- [x] **P2.9 rotation delay set, and recorded where it can be checked.** Phase 1 modelled the delay at
      zero, so the control existed and did nothing. It is now 3 registry positions by default and
      configurable per deployment.
      - **It matters more than when it was written.** Since P2.2, every encryption-key rotation takes
        the emergency path — vouching for a successor means signing and a KEM key does not sign — so a
        stolen admin key redirecting every future delivery is exactly what this delay slows.
      - **The projection forced the real design.** `trust/projection.go` re-derives every key's state
        from the entries alone and refuses a log whose activations break its own rules, including this
        one. A delay living only in the platform's configuration could not be checked by a replayer,
        and would let a platform lower its setting afterwards to justify an activation that was early
        when it happened. So the delay travels with the registration: the entry records it
        (`omitempty`, so entries never on the emergency path hash exactly as before), the row keeps
        it, and both the activation gate and the replay read the same number. A test proves lowering
        the setting does not release a key already waiting.
      - It moved off a package-level `var` onto `Governance`, so it is deployment policy rather than a
        mutable global two tests could fight over.
- [x] **P2.9 abusive-revocation detection (TH-19).** An institution that issues credentials can also
      unmake them, and one that revokes its whole book at once has done something no customer asked
      for. An hourly job compares each issuer with itself and records what it finds.
      - **It notices; it does not act.** The threat model's response is to suspend or revoke the
        issuer, which is a governance decision. Suspending automatically on a count would hand anyone
        who can cause revocations a lever to take an institution offline — a detection control turned
        into a denial of service. A customer whose credential was wrongly revoked is harmed; a bank
        cut off because somebody provoked a threshold is harmed too, and by us.
      - **Each issuer is judged against itself.** A large issuer revoking fifty in an hour is Tuesday;
        a small one revoking fifty has emptied its book. One platform-wide threshold is either so high
        it never fires for the small issuer or so low it fires constantly for the large one, and both
        ways it stops being read. Two bars: a floor below which nothing counts, and a multiple of the
        issuer's own previous window.
      - The record names the issuer and the counts and nothing about any customer — which credentials
        were revoked is already in the status events, and repeating it would put a list of affected
        people in an alert.
      - Tested: the judgement table on its own, including a large issuer's ordinary day and a small
        one's emptied book, and the counting query run against a real database so a schema change is
        caught rather than discovered by the job failing quietly at three in the morning.
- [x] **P2.1 completed (2026-10-08) — signing agents sign in OpenBao.** Found while checking the Gate 2
      list: P2.1 had been marked done with KEKs in transit, but its design's first "must hold" — *a
      signing agent that fetches a key has gained nothing over a file* — was not met. `cmd/signing-agent`
      still read Ed25519 seeds from files, and neither compose nor CI ran OpenBao.
      - **`keyprovider.TransitSigner`.** An agent's key is a non-exportable Ed25519 transit key named
        `<prefix>-<env>-sign-<owner>-<purpose>`; the agent holds the public half and asks OpenBao to sign
        a specific version. Each signature is verified locally before it is released, and a key that is
        exportable or not Ed25519 is refused. Institution and platform purposes are kept apart by name.
        Key ids are unchanged (`<owner>.<purpose>.v<N>`, `platform/<purpose>/v<N>`), so the registry and
        the agent's checks see nothing different.
      - **The agent chooses by `AGENT_BAO_ADDR`** and **`ENV=prod` requires it**. Its own variables, not
        the gateway's, and `AGENT_BAO_TOKEN` must differ from the core's `BAO_TOKEN`: a core whose token
        could call `transit/sign` on an agent's key would skip every check the agent makes. The drills
        caught the first version sharing `BAO_ADDR`. The OpenBao *policies* that make the two tokens
        actually different (the core's denied `transit/sign/*-sign-*`) are deployment configuration and
        are not yet written — recorded for the per-institution policies P2.1 names. Every
        check the agent makes — purpose, schema, approval, rate limit, signing log — still happens before
        it asks. `trustctl agent bao-keygen --name <keyring> [--rotate]` creates or rotates the keys and
        prints the key ids and public halves the registry needs. Withdrawing a version is raising the
        key's minimum signing version: oldest first, where files could withdraw any one version.
      - **Compose and CI.** An `openbao` service under compose's `custody` profile, and an OpenBao service
        container in CI with transit enabled before the tests, so the transit tests run in CI instead of
        being allowed to skip. **Not run locally: there is no Docker on this machine**; the first CI run
        is the check.
      - Tested against OpenBao: a signature verifies under the registry's public key, a
        credential_signing key refuses a status-list context, the export endpoint refuses, rotation gives
        two signers and withdrawal leaves one. The real binaries were smoke-tested: `trustctl agent
        bao-keygen`, then `signing-agent` starting on three OpenBao keys; with `ENV=prod` and no
        `BAO_ADDR` it refuses to start.
      - **Still open, recorded rather than built:** the gateway's *digest keyring* and its local platform
        keys are read through the file keyring, which refuses `ENV=prod` — so a production gateway cannot
        start yet. Moving the digest keys to transit HMAC is a production-deployment change and is
        **Phase 6**'s (KMS/HSM custody), unless the product owner wants it in Gate 2. The local keyring
        is refused with `ENV=prod` only; the design's "dev only" would also refuse `test`.
- [x] **P2.9 complete (2026-10-08) — the last four of Phase 1B's debts.** Built under the
      compressed discipline, at the product owner's direction to finish the build in one day:
      `scripts/check.sh` per item, a few targeted tests where a step was destructive or uncertain, and
      `verify.sh` once at the end. **Quorum approvals are Phase 5**, not Phase 2: the P2.9 line reads
      "rotation-delay and quorum enforcement", but 06 §21 assigns quorum to consortium governance.
      Recorded rather than built early.
      - **R-24, evidence invalidation and its review task** (`37324ab`). An institution withdraws its
        own finding (`POST /api/v1/evidence/{evidence_id}/invalidate`, reviewer role, one of four reason
        codes). The router now consumes the evidence topic: on `EvidenceInvalidated` it tells every
        relier whose link basis names the finding — all five kinds of finding are searched — and opens
        a `RELIANCE_REVIEW` task in that relier's tenant about its own link, plus a `DECISION_REVIEW`
        task for the recording institution about the session that consumed it. **Nothing is suspended
        or reversed automatically**: the evidence machine's own doc calls it a judgement, not a
        cascade, and one bad provider severing every link that ever used it is the larger harm. Tasks
        are answered `RELIANCE_UPHELD` or `RELIANCE_WITHDRAWN` over `/api/v1/review-tasks`; the answer
        is audited in the recipient's chain and never rewritten. Migration 000048. The design checks
        caught three conventions on the way: a constraint ending `_known` is read as a state machine's,
        new subject columns need a PII review entry, and the BOLA suite needs an owned object for every
        object route.
      - **§41.7 retention as configuration** (`0c6685f`). `retention_period_days`, `retain_rejected`
        and `rejected_retention_days` are policy keys, validated at load (`retain_rejected` without a
        period is refused), defaults in `policy.DefaultRetention`. A block's retention clock uses its
        institution's own period. Two sweeps settle what Phase 1 left undecided — a rejected, expired
        or cancelled session's raw material sat `STAGED_ENCRYPTED` for ever; it is now kept until a
        date or purged — and schedule the purge of kept material whose date has passed. The periods
        still need legal review (Phase 6).
      - **R-18, epoch KEKs** (`45028a8`). Each KEK version is an epoch. The `kek-epochs` job turns it
        every 30 days, rewraps live DEKs forward (conditional on the version read, so a key destroyed
        meanwhile stays destroyed), marks a version drained when nothing live uses it, and destroys it
        35 days after that — the backup window — via the keyring's files or OpenBao's
        `min_decryption_version` and `trim`. A destroyed DEK is never rewrapped, so its copies in
        backups and WAL die with their epoch. `kek_epochs` (migration 000049) records when each epoch
        started, drained and was retired. **A test earned its place:** OpenBao refuses to trim until
        `min_encryption_version` is raised too, which the transit test found before the job did.
        Both providers are tested: the carried-forward key still opens, the left-behind one does not.
      - **R-23, minimal disclosure** (`82dda6d`), on unit-test evidence (**OD-26**, see the Decisions
        Log). The two selection points become `DisclosableClaims` and `SelectDisclosed` and are tested
        on a four-claim credential with a strict-subset request: only those claims are delivered, each
        opens its own commitment, the withheld ones cannot be opened with any delivered salt, a claim
        below the relier's assurance refuses the request, and nothing absent is invented.
- [x] **P2.2 HPKE push delivery.** The relier is sent the package instead of collecting it — and can
      still collect it, whatever the push does.
      - **The crypto** (`internal/crypto/hpke`, RFC 9180 via `cloudflare/circl`, to the §22.11
        contract). Three properties the tests hold. The **sender does not choose the cryptography**:
        a package names its suite and `Open` refuses any but the one contracted, because accepting
        the sender's choice is the same mistake as a verifier taking `alg` from the signature it is
        checking. The **binding is recomputed, never read from the package**: `Open` computes the
        presentation, authorization and claim set from what the caller already knows, compares, then
        hands the *recomputed* bytes to HPKE, so a tampered binding fails the AEAD even if it passed
        the comparison — the same sealed bytes will not open under a different presentation, a
        different authorization, or a wider claim set. And **claim order is the caller's property**,
        not the package's: JCS orders an object's keys but not an array's elements, so the names are
        sorted before they become AAD.
      - **An encryption key cannot speak for itself.** A signing key proves possession by signing; an
        X25519 KEM key makes no signatures, so the institution's admin key asserts it instead, under
        `ukyc/hpke-key-binding/v1`. `hpke_encryption` is the first purpose that signs **nothing**, and
        that is structural: its entry in the purpose table is empty, so `Allows` refuses every context
        without a denylist to maintain. A proof of possession offered alongside a binding is refused
        rather than ignored — one that verified would mean the key is a signing key after all.
      - **A consequence that fell out rather than being chosen.** Vouching for a successor is
        *signing*, so no encryption key can ever vouch for its replacement. Replacing a working one is
        therefore **always** the emergency path, not only when the old key is already gone. Without
        that, a stolen admin key could redirect every future delivery the moment it was used; the
        rotation delay is what puts the redirection in the log before it takes effect.
      - **A registered key now says which kind it is.** `KeyRow.PublicKey` was `ed25519.PublicKey`,
        which is itself `[]byte` — so widening it to `[]byte` would have let a KEM key reach a
        signature check with the compiler silent. A distinct named type cannot, and the compiler found
        all ten call sites, each of which now says what it needs through `Signing()` or `Encryption()`.
      - **A push never moves the delivery's state machine.** The delivery stays AVAILABLE whether a
        push succeeds, fails or is dead-lettered, and the single-use authorization is consumed only
        when the relier actually retrieves. A 2xx says bytes were accepted by a web server; it is not
        evidence an institution has taken custody, and burning an authorization on it would make a
        flaky endpoint look like a completed disclosure. "Push is an optimisation, never the only
        path" is therefore a property of the schema, and a test pulls a dead-lettered delivery to
        prove it.
      - **Sealed once, re-sent unchanged.** Sealing opens the claims, which is an audited decryption;
        sealing per attempt would make one delivery look like six unwraps in the log that exists to
        make unwraps countable. A test asserts a retry sends byte-identical bytes.
      - **A fault an existing test found, not me.** `TestANotificationCarriesNoPersonalData` walks
        every announceable event and refused `delivery.push`. It was right: `KnownEvent` had been
        answering two questions — may the builder announce this, and may an endpoint ask for it — and
        a push is the second but not the first. They are separate lists now, because a notification is
        asserted to carry no personal data while a pushed package carries claims. One list for both is
        how a package would eventually be built through the path that promises there is nothing
        sensitive in it.
      - **Assembled in the running gateway.** Two jobs beside `webhook-send`: `delivery-push-queue`
        finds deliveries whose relier has both an endpoint asking for packages and a registered
        encryption key, and `delivery-push` seals and sends what is due. Queuing is a scan rather than
        a call inside the transaction that makes a delivery available — for the reason a webhook is
        sent from a job — so a relier's endpoint being down can never be why a state change rolls
        back. It is also self-healing: an institution that registers an endpoint today gets pushes for
        deliveries that were already waiting, and a delivery already collected is not pushed after the
        fact.
- [x] **P2.5 step-up flow** (the API route is the one piece still open).
      - **A fourth outcome.** STEP_UP_REQUIRED asks the customer for one more thing rather than
        queueing them for a human. It ranks between manual review and verified: milder, because nobody
        has to look at it; stricter, because the session does not proceed until the evidence arrives.
      - **A hard gate can never become one**, and structurally rather than by rule — the gate branch
        returns REJECTED before any outcome mapping is consulted. A failed source signature is not
        something more evidence fixes, and asking the customer for another document would be asking
        them to paper over a forgery. A test asserts it against a policy that maps everything it can
        to step-up.
      - **Its own session state, not a flavour of MANUAL_REVIEW**, because the two wait on different
        people. A reviewer is staff and has an SLA; a customer is not and does not. Counting one as
        the other would make a queue of customers look like a backlog of work nobody is doing, so a
        step-up starts no review clock and `Advance` reports it as waiting on STEP_UP.
      - **One guard, shared.** Going back to scoring needs new evidence, so that neither a reviewer
        nor an institution can re-roll the same evidence until the engine returns a number they
        prefer. The engine-fault exception from Sprint 1.9 is carried across unchanged. The guard was
        extracted rather than copied, so the two paths cannot drift.
      - **Two findings worth keeping.** Adding an outcome has a migration cost, now paid at load: a
        declared precedence must rank every outcome, so a policy ranking policy v1's three is refused
        rather than leaving the fourth ordered by accident. And `insufficient_evidence` and `rules`
        took their values on trust in Go, checked only by the JSON schema — a typo became an Outcome
        of severity zero, which loses every conflict silently. Both are validated in Go now.
      - **A trap only half-closed, and labelled as such.** An UNKNOWN the orchestrator retries can use
        a whole attempt cap before the decision, so a step-up could park a session waiting for an
        attempt nobody can make. `openStepUp` falls back to review when *nothing* in the session can
        be attempted again. That is the weak form — it does not prove the evidence the policy was
        unhappy about can be retried — and the comment says so rather than implying otherwise.
      - **A bug of my own making, and how it was found.** The database constraint saying which
        decisions may be superseded was widened without its counterpart in Go, so re-scoring a
        stepped-up session raised PRIOR_DECISION_NOT_IN_REVIEW — which `Advance` correctly treats as a
        race and retries for ever. It surfaced as a session that would not settle, and was found by
        printing what `Advance` was swallowing rather than by guessing: a conflict looks like
        WaitingRaced with no error from outside. A schema rule and a code rule that say the same thing
        have to change together.
      - **One call, and the platform finishes it.** `POST /verification-sessions/{id}/step-up-submissions`
        names the check the customer answered again; the platform runs it and scores the session again
        once the evidence lands. There is no second call, because making an institution poll for a
        moment the platform can see for itself would be asking it to do the platform's waiting — the
        same reason webhooks and pushes are sent from jobs rather than from the request that caused
        them.
      - **The transition is the platform's, and says so.** Attributing it to the institution would
        credit it with a moment it was not present for. The audit chain already tells the true story
        in three records: the institution asked for the check, the evidence was recorded, the platform
        scored again. Each actor is named for what it actually did.
- [x] **P2.7 observability** (the exporter wiring is the one piece still open).
      - **Traces that cannot carry a person.** The requirements name one real risk in this epic — a
        span attribute is a log line by another name, and instrumentation that accepted arbitrary
        attributes would route around both the PII lint and the captured-log scan. So the name is made
        unrepresentable rather than scanned for: `internal/tracing` has no `Attr(key, value)` and no
        map argument. Twelve keys are declared once; identifiers are uuids and the rest are enums the
        system already writes to logs and audit records, so no value in the vocabulary can be a
        person.
      - **Default-deny on export**, because a closed API only binds callers who use it. Everything
        reaching the exporter — including spans this codebase did not create — is narrowed to the
        declared keys, so an instrumentation library added later cannot widen what leaves the process.
        A denylist would have to keep up with every field anyone adds, and the one that is missed is
        the one that leaks. Tested by dropping exactly what instrumentation attaches: a name, a URL
        query, an authorization header, a SQL statement.
      - **No `otelhttp`**, deliberately: third-party HTTP instrumentation attaches its own attributes,
        URL queries among them, and vetting what each version of each library records is a standing
        commitment nobody keeps. `Route` is the registered pattern and never the request's own path,
        because the path carries identifiers chosen by whoever sent it.
      - **One trace id across a request**, started in `Protect` where the matched pattern is known and
        wrapping every decision below it, so a request refused by authentication is as followable as
        one that succeeded — the refusals are usually what an operator is looking for. An incoming
        W3C traceparent is continued, which is what makes a signing request followable from the
        gateway into an agent and on to the registry.
      - **Log lines name their trace.** A trace unreachable from a log line, and a log line
        unreachable from a trace, are two tools instead of one. Both identifiers are random numbers
        the platform generated; a line written outside a trace is left exactly as it was rather than
        given an empty identifier somebody might search for.
      - **Tempo and Grafana in compose, behind a profile.** Loki and Prometheus are named in the tech
        stack and deliberately absent: nothing ships logs to one and nothing exports metrics to the
        other, so adding them would stand up two services that do nothing. **Unverified** — docker is
        not installed on the development machine, so the compose file has not been started or parsed.
      - **Opt-in, and never a reason not to serve.** An OTLP exporter is installed only when
        `OTEL_EXPORTER_OTLP_ENDPOINT` names one. The variable is read in our code rather than left to
        the exporter's own default, which falls back to localhost:4318 — a deployment that never asked
        for tracing would otherwise spend every batch interval reaching for a collector that is not
        there, and in a dev compose would send traces to whatever else was on that port. A collector
        that cannot be reached is logged and the gateway carries on: observability is not a dependency
        of correctness. The flush on shutdown uses a fresh context, because by then the service's own
        is cancelled and a flush on a cancelled context sends nothing — throwing away the traces of
        the shutdown itself, which are the ones wanted after an incident.

### Two tests that were measuring the database, not the code

Both surfaced by running the suite against a **rebuilt development database**, and both would have
failed eventually on CI or on a demo machine for no visible reason.

- **Settling was bounded by a step count.** Four drive loops advanced a session a fixed number of
  times — 50, 50, 60 — and called it stuck when the count ran out, which makes the assertion depend
  on how fast the database is. Under contention `WaitingRaced` recurs and burns the budget without
  the session being stuck at all. They now count only attempts that neither moved the session nor ran
  a check, so they measure progress rather than speed; a generous absolute cap still fails a genuine
  livelock rather than hanging.
- **A consent was selected by position.** A transfer carries two consent rows — the disclosure the
  holder answers, and the standing update permission offered beside it, which is DENIED whenever the
  holder does not opt in. Six queries across three test files selected on `transfer_session_id`
  alone and took whichever row the database yielded first; on the rebuilt database that order changed
  and `TestACancelledTransferTakesItsConsentWithIt` read the wrong consent. They now name the consent
  they mean through `consent.TypeTransferDisclosure`, so renaming the enum cannot silently
  reintroduce it. The e2e tests already did this correctly — the flaw was confined to the transfer
  unit tests. Same lesson as the reuse drill in Sprint 1.9: select by type, never by position.

### Development environment

- **The repository moved to `~/dev/ukyc`.** It had been under `~/Desktop`, which macOS iCloud syncs.
  On 2026-10-03 that sync created ~180 conflict duplicates (`approval 2.go`, `internal 2/`, a copy of
  every migration) and deleted ~70 tracked files mid-session. `.git` survived and every duplicate
  proved byte-identical to committed content, so nothing was lost — but only because the work had
  just been pushed. A git repository does not belong in an iCloud-synced folder.
- **All branches are on GitHub.** Sprints 1.5–1.9 and the Phase 2 branch had never been pushed; they
  are now, and no commit exists only on this machine.
- **The development database was rebuilt** from the 42 migrations: 5315 MB → 12 MB. Every row was
  test residue — 36,544 tenants over three days, all created by tests that make their own. The
  rebuilt schema was dumped and diffed against the old one: identical once Postgres's OID-derived
  trigger-name suffixes are normalised. The underlying leak (each run leaves its tenant behind) is
  not fixed, and is logged as hygiene work.

## Phase 2 — Gate 2 readiness (2026-10-08)

Assessed against the draft checklist in `docs/phase-2/backlog.md`. Evidence is this file's entries and
the runs below; nothing is marked met on the strength of a note alone.

**Runs.** `verify.sh` green: 1033 tests under the race detector (56 packages, one allowed skip), 48 under
the dev build tag, golangci-lint 0 issues on both builds, PII lint and secret scan clean. Drills, real
binaries against a throwaway database: trust-registry 26, issuance 23, transfer 32, reuse 57, change 92
— **230 checks, 0 failed**. `scripts/check.sh` runs a changed package in seconds.

| # | Gate 2 item | Status | Evidence / what is open |
|---|---|---|---|
| 1 | Webhook registered, signed, no personal data, replay refused | **Met** | P2.3 complete; `webhook.CarriesNoPersonalData` |
| 2 | HPKE push delivered, verified by the relier, retried, still pullable | **Met** | P2.2 |
| 3 | `STEP_UP_REQUIRED → VERIFIED` with every score readable | **Met** | P2.5 complete |
| 4 | Keys in OpenBao; no private key leaves; local keyring refused outside dev | **Partly met** | KEKs (P2.1) and agent signing keys (today) are in transit and never leave it. **Open:** the gateway's digest keyring and local platform keys are still files, so a prod gateway cannot start; the OpenBao policies separating the core's token from an agent's are not written; the local keyring refuses `prod` but not `test` |
| 5 | Device key registered; presentation bound to it; no-device holder still presents | **Met** | P2.4 complete |
| 6 | Unapproved signing request refused | **Met** | P2.9 part 1, `TestTheAgentNeverSignsAnApproval` |
| 7 | One trace id across gateway, agent, registry; zero PII in logs or spans | **Met** | P2.7 complete |
| 8 | Scoring properties green; an invalid policy refuses to load | **Met** | P2.8, P2.6 |
| 9 | Threat model re-walked (TH-14, 16, 17, 19, 20, 21) | **Met** | TH-14, TH-17 → IMPLEMENTED; the rest PARTIAL with what remains and its phase; `designcheck` green |
| 10 | `verify.sh` green, drills green, per-batch check under a minute | **Met** | Runs above. Both E2E-03 and the trust-registry drill had to learn the rotation delay set in `6c6a5a7`, which had never been through a full run |
| 11 | Docs as-built; R-18, R-21, R-23, R-24 closed or re-recorded | **Met** | Risk register and §41.7 updated; R-23 closed on OD-26's unit-test evidence |
| 12 | Explicit acceptance by the product owner | **Met 2026-10-08** | Accepted; item 4's open parts moved to Phase 6. OD-26 stands as unit-test evidence |

**Not verified on this machine:** the OpenBao service in CI and compose (no Docker here). The first CI
run on the pushed branch is that check.

## Target Architecture — Accepted as Phase 2B (2026-10-08)

The product owner set a new direction: institutions hold their customers' documents, videos, claims and
credentials; uKYC becomes the identity/trust network layer; no holder or wallet app; reuse is
institution-driven and verified against both the government/source signature and the original
institution's signature.

- [x] Read-only audit of the current code against that target: `docs/target-architecture/01-audit.md`.
      Verdict: **currently a different design** — hosted custody, encrypted and tenant-scoped, but
      platform-stored and platform-keyed. It also found that a relier cannot re-verify a government
      signature today (the document commitment covers a platform HMAC, and government keys are never
      written to the registry).
- [x] Migration plan: `docs/target-architecture/02-migration-plan.md` — 13 steps, additive first, no
      registry redesign, legacy records readable throughout, nothing deleted before a verified export.
- [x] **OD-1: roadmap amended and ADRs written (2026-10-08).** Phase 2B inserted before Phase 3;
      ADR-027–030 in `docs/phase-2b/adr/`. Product-owner notes: initial KYC documents come in through
      `/ovd-sources` (uKYC pulls from the government source); at reuse the relier checks the digital
      signatures of both the government and the institution that verified the person. Original text: The plan pulls Phase 4 (mock institutions) and Phase 5
      (identity resolution, cross-institution reuse) ahead of Phase 3, which the phase rule does not
      allow without the product owner's explicit re-sequencing. Nothing in it is built until Gate 2 is
      accepted and that decision is made.
- [ ] OD-2 … OD-14, listed in the plan's §25.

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
- **Phase 0 gate + ADR-001 (2026-09-16):** product owner accepted Phase 0 as done and accepted
  ADR-001, choosing to build the complete advanced core (Gate 1A then Gate 1B) rather than the lean
  variant. Roadmap and tech stack amended the same day.
- **Phase 1 key custody (proposed):** each institution's signing keys live in a separate signing-agent
  process with its own secrets mount; never in PostgreSQL or the core. (Source: ADR-018)
- **Phase 1 liveness integration (proposed):** Liveness Provider Contract v1 + engine change list; the core
  uses a labelled stand-in and an HTTP adapter whose results are always `UNVALIDATED_MODEL`. (Source: ADR-024)
- **Phase 1 package format:** multi-file markdown under `docs/phase-1/`, one file per ADR.
- **Phase 1A scope decisions (2026-09-17, product owner).**
  - Orchestrated holder biometric enrollment moves to Gate 1B with P1.12.
- **Stand-in enrollment for the transfer (2026-09-19, product owner).** The stand-in minimum of P1.12's
  orchestrated enrollment comes forward into Sprint 1.6, dev only, so a transfer runs end to end over the
  API. The liveness engine adapter, contract files and conformance stay in P1.12 (Sprint 1.8).
  - `ovd-uploads` and the institution OSV review path move to Phase 4, the mock ecosystem.
  - `capture-challenges` stay in Phase 1B.
  - The Sprint 1.3 branch is not pushed until the product owner asks.
- **Concurrent duplicate onboarding (2026-09-18, product owner).** Detect at the earliest authoritative
  identity check, with an atomic reservation and explicit routing: concurrent duplicate → review; existing
  identity → reuse (1B); suspected KYC change → change flow (1B); unknown → review. A later session never
  replaces a VERIFIED decision. Built in Phase 1A with every route going to review until 1B.
- **KYC change propagation (2026-09-18, product owner).** A new requirement: changes to verified data flow
  to dependent institutions as new block versions and successor credentials, with per-dependent delivery and
  acknowledgement tracking and no rewritten history. Assigned to Phase 1B (it needs credentials, signing,
  the verifier and reliance links) and designed in `docs/phase-1/18-kyc-change-propagation.md`. The issuer
  stays blind to its dependents; updates reach only institutions with a reliance link and consent.
- **Gate 1A accepted (2026-09-18, product owner):** "continue with phase 1B (1A completed)". Phase 1B starts
  with P1.6. The signing agent and `trustctl` stay inside the api-gateway module as separate binaries (they
  share internal crypto packages); the process and secrets-mount separation is what the design requires.
- **Gate 1B PASSED (2026-10-02, product owner):** "gate 1B accepted, continue with phase 2." Phase 1B is
  complete; Phase 2 is unlocked. Record: `docs/phase-1/gate-1b-record.md`.
- **Phase 2 run under compressed discipline (2026-10-02, product owner: "do wat evere needed"),** to fit
  a 5–6 working-day target for a client/investor prototype. Agreed trade-offs, recorded so the cost is
  visible rather than silent:
  - `verify.sh` runs **once a day** rather than once a batch; a new `scripts/check.sh` gives a
    sub-minute per-batch check. Breaks are therefore found later, bundled with other changes.
  - Mutation testing only on **security-critical** decisions: cryptography, authorization, key custody
    and holder binding. Elsewhere a passing test is taken at its word, which Sprint 1.9 showed is a
    real risk (its one surviving mutant found that minimal disclosure had never been demonstrated).
  - No long-form sprint plans or design-pass write-ups; **`docs/phase-status.md` stays current**,
    because that is what lets any later session pick up accurate state.
  - Epics are built in order of how crucial they are, so that if the 5–6 days run out, what is missing
    is HPKE push, step-up and policy v2 rather than holder binding or key custody.
- **Open decisions taken as defaults under the same instruction (2026-10-02), reversible and recorded so
  the product owner can object:**
  - **OD-23 — OpenBao layout:** one mount with per-institution key paths and policies, not namespaces.
    Namespaces are a heavier operation for no gain at the trust boundary this system actually claims.
  - **OD-24 — webhook signing:** a new `webhook_signing` key purpose rather than reusing the platform's
    `presentation_binding` key. One key, one meaning.
  - **OD-25 — device keys and biometrics:** a device key **adds to** the holder check rather than
    replacing it; the biometric capture may be skipped only when the passkey required on-device user
    verification. Replacing it outright would let a stolen unlocked phone present a credential, and for
    KYC the presence of a *person* is the point. This keeps §18.2's outcome matrix intact.
  - **OD-26 — minimal disclosure evidence (2026-10-08, pending explicit confirmation):** accepted
    as **unit-test evidence** rather than extending the signed-document stand-in to carry a name and
    date of birth. Taken as the default when the product owner asked for P2.9 to be finished in one
    day, and stated to them before the work started; the alternative remains open for Phase 4's mock
    ecosystem. Gate 2 acceptance should confirm or overturn it.
  - **OD-26 — minimal disclosure (R-23):** deferred to Phase 4 with the mock ecosystem. Extending the
    signed-document stand-in touches signed fixtures and the drill catalogue, which is not a 5-day
    change; R-23 stands recorded, and E2E-02's assertion D still fails the day a credential grows.
- **Liveness deferred to last (2026-10-02, product owner):** "the liveness we will integrate at last."
  P1.12 (Liveness Provider Contract v1 adapter and conformance) moves out of Phase 1B to the end of the
  roadmap, after Phase 6. Gate 1B is assessed with the labelled stand-in as the shipped provider — which
  every control already assumes, since `provider_class` travels with the evidence and a non-`VALIDATED`
  class cannot satisfy a hard gate outside dev. The two Gate 1B rows naming the adapter are recorded as
  deferred with their phase. Ask for the engine's current path when P1.12 starts.
- **Delivery sequence after Phase 2 (2026-10-02, product owner):** finish Phase 2 and **notify them**;
  then upload the repository to GitHub; then make a copy as a **new repository named "mini project"**
  holding the system *only up to Phase 2*, as a frozen, deliberately scoped deliverable; then continue
  advancing uKYC itself through Phases 3–6 in the main repository. The mini project never receives
  Phase 3+ work.
- **Runtime configuration (2026-09-18).** Setting `SECRETS_PATH` enables the onboarding API and the
  gateway's background work. It then requires `ENV` (no default), `BLOB_PATH` and `POLICY_PATH`, and the
  gateway refuses to start without its keys. Compose empties these for the container, which serves its
  health check only.

## Workflow

- Planning for each phase happens in a fresh chat.
- Implementation happens in Claude Code / your IDE, against the actual repo.
- This file is updated at the end of each planning session and at every phase-gate transition.
- Start of next chat: read AGENTS.md + this file, run git status/log, then resume.
