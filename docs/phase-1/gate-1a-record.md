# uKYC — Gate 1A Record

**Gate:** 1A, Core Onboarding Skeleton ([16 §44.1](16-phase-boundaries-and-roadmap.md#441-gate-checklists))
**Status:** **NOT PASSED — evaluation in progress.** 5 items met, 3 partial, 1 open (product-owner acceptance). Updated during Sprint 1.3.
**Evaluated:** 2026-09-17, at the end of Sprint 1.2
**Branch:** Sprint 1.2 merged to `main` (PR #3); Sprint 1.3 on `feature/phase-1a-sprint-1.3-gate-closure`

This record says, item by item, what the evidence is and what is missing. An item is *met* only if its
evidence is a test or artefact that exists in the repository and passes. Open work is planned in
[`sprint-1.3-plan.md`](sprint-1.3-plan.md).

## Checklist

| # | Gate 1A item | Status | Evidence | Missing |
|---|---|---|---|---|
| 1 | G-01: ADR-001 accepted; roadmap and tech-stack amendments merged | **Partial** | ADR-001 accepted 2026-09-16; amendments in `ce076d7` | Merged to `main` in PR #3 (2026-09-17); Sprint 1.3 work is on `feature/phase-1a-sprint-1.3-gate-closure`. Its first GitHub CI run passed lint, tests and the dev-tag E2E suite, but the Docker build failed: the image was `golang:1.25` and `go.mod` requires 1.26. That is fixed, and a test now catches the drift. A green run is still to be shown |
| 2 | Session → stand-in evidence → gates → `score-stub-v0` → policy → decision → Identity Block `ACTIVE`, reproducibly, with reason codes and versions | **Met** | `internal/e2e` (dev tag) — see [below](#item-2-end-to-end) | — |
| 3 | Every legal and illegal transition test generated and green for 1A FSMs | **Met** | `internal/schemacheck` conformance suite: 11 machines, 707 state/trigger pairs, 101 legal. The reverse parity check fails if a machine's package is left out of the suite | — |
| 4 | Audit chain verifies; checkpoints issued; no PII in events, audit or logs (PII lint + log scan) | **Partial** | Chain verification in every domain suite and E2E. `scripts/lint-pii.py` in CI. E2E scans domain events and worker logs for fixture identifiers (the log scan fails if the worker's raw provider error is logged again). Checkpoints are now **issued by the running gateway**: the `audit-checkpoints` job signs each tenant's chain on its cadence, and `TestTheGatewayRunsOnboardingWithoutBeingDriven` verifies one over the API and acknowledges it (Sprint 1.3 batch 5) | No scan of the service's captured logs in CI |
| 5 | AES envelope for all P2/P3 data; no plaintext PII columns; no key material in DB or repo | **Partial** | Envelopes: OVD claims (C2), raw documents (STREAM), block claims (C3), biometric templates (C4). `TestNoColumnHoldsPlaintextPersonalData` flags any unreviewed PII-shaped column (a planted `identity_blocks.legal_name` failed it). DEKs are stored wrapped; KEKs live only in keyring files under `SECRETS_PATH` | **No automated secret scan** of the repository |
| 6 | Idempotency, concurrency and failure-path tests (T-FR-01…05, 11, 12) green | **Met** | T-FR-01: `TestAnUnavailableDocumentProviderEndsInReview` (document provider exhausted, then MANUAL_REVIEW) and `TestExhaustedAttemptsAreInsufficientEvidence`. T-FR-02, 03, 04, 05 in `internal/e2e` (T-FR-04: three liveness attempts, then REJECTED `LOW_QUALITY`; retry rules in `TestALowQualityFindingIsRetriedWithinTheCap`). T-FR-11, 12 in `verification/worker_test.go`. Idempotency and concurrency: replay tests in every store, API retries answered from the record, `TestConcurrentAdvancesSettleOnOneOutcome`, kernel soak tests | A document *source* that does not answer a pull returns 503 and records nothing; the session waits for a document until its TTL |
| 7 | Security review: authz matrix tests, BOLA suite, forbidden-endpoint check | **Met** | Authz matrix: `internal/authz` tests. BOLA (T-AZ-02): `TestEveryObjectRouteHidesAnotherTenantsResources`, generated from the route table; each object route answers another tenant exactly as it answers a missing resource and changes nothing, and removing a tenant filter fails it. Forbidden endpoints (T-API-02) over `ukyc.yaml`. Every route classified in one protection table, applied before parameter parsing | Not in Phase 1A by product-owner decision (2026-09-17): `ovd-uploads` and `osv-review` move to the Phase 4 mock ecosystem; `capture-challenges` stay Phase 1B. Request bodies are not schema-validated at the edge; the domain refuses bad values |
| 8 | Documentation updated to as-built; known issues recorded | **Met** | Implementation notes in 03, 09, 10 (§30.4, §30.10, §30.15), 11 and 02; sprint plans with a practical note per batch; this record | — |
| 9 | Explicit acceptance by the product owner | **Open** | — | Requested once items 1 and 4–7 are closed |

## Item 2: end to end

`internal/e2e/onboarding_test.go` uses the real stand-in providers. Document signatures are checked
against the trust list, and integrity and expiry are checked by the core rules.

- **E2E-01 (1A variant).** `fx-pass-001` ends `VERIFIED` with the block ACTIVE at version 1. Along the way:
  - the decision records its §28.4 rule, gate results, policy version and digest
  - the score records its model version, feature schema version and keyed input hash
  - all 8 evidence types are labelled `STAND_IN`
  - liveness and match come from one capture
  - the audit chain verifies
  - no fixture identifier appears in any domain event or worker log line
- **Reproducibility.** `fx-pass-001`, `fx-mismatch-006` and `fx-sanctions-010` each run in two
  unrelated institutions. They produce the same outcome, rule, reason codes, gate results and policy
  version, and byte-identical canonical score results.
- **Fixture catalogue.** Signature tampered, document expired, spoof, mismatch and low quality are
  REJECTED. Sanctions hit, a biometric-auth FAIL with no rule, and an inconclusive match go to
  MANUAL_REVIEW. A duplicate person goes to MANUAL_REVIEW with the second block still PROVISIONAL. A
  source timeout waits for a document.
- **The fourth stand-in control.** Stand-in evidence evaluated for `test` is REJECTED with
  `PROVIDER_CLASS_NOT_PERMITTED`.

## Known issues and decisions for the product owner

1. **Holder biometric reference enrollment is not orchestrated.** *Decided 2026-09-17: moved to Gate 1B
   with P1.12.*
   - `biometricref.References.Enroll` is built and tested (consent-gated, live-capture only, destroyed
     on withdrawal, database-enforced).
   - Orchestrating it needs the template-extraction contract, which belongs to the liveness engine
     integration.
   - **Needed first:** the current liveness engine path.
2. **A duplicate found only at block activation.**
   - The duplicate check before the decision is what normally catches a duplicate.
   - A duplicate that appears between that check and activation leaves the session in DECISION_MADE
     for an operator. The §30.9 note says "to MANUAL_REVIEW", but a VERIFIED decision cannot be
     superseded.
   - The design documents need that note corrected.
3. **Error text in logs and columns.**
   - The check worker now logs an error classification, not provider error text.
   - The outbox still stores handler error text (bounded, 500 characters) in `last_error`.
   - HTTP error logging includes the internal cause.
   - Neither carries request or claim data today; the captured-log scan in Sprint 1.3 is the control
     that keeps it that way.
4. **Services not wired into the binary.** Outbox workers, check workers and timer sweepers exist as
   library code and are driven by tests. The gateway binary does not start them yet.
5. **Local database resets during development.** `migrate down` rolls back every migration; single
   steps are `migrate steps -n -1`. The local development database was reset once by mistake on
   2026-09-17. It held only test fixtures.
