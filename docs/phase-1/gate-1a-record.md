# uKYC — Gate 1A Record

**Gate:** 1A, Core Onboarding Skeleton ([16 §44.1](16-phase-boundaries-and-roadmap.md#441-gate-checklists))
**Status:** **NOT PASSED — evaluation in progress.** 7 items met, 1 partial (a green CI run on GitHub), 1 open (product-owner acceptance). Updated during Sprint 1.3.
**Evaluated:** 2026-09-17, at the end of Sprint 1.2
**Branch:** Sprint 1.2 merged to `main` (PR #3); Sprint 1.3 batches 1–7 and the system-run fixes merged (PR #4, #5, 2026-09-18); batch 8 on `feature/phase-1a-sprint-1.3-gate-closure`

This record says, item by item, what the evidence is and what is missing. An item is *met* only if its
evidence is a test or artefact that exists in the repository and passes. Open work is planned in
[`sprint-1.3-plan.md`](sprint-1.3-plan.md).

## Checklist

| # | Gate 1A item | Status | Evidence | Missing |
|---|---|---|---|---|
| 1 | G-01: ADR-001 accepted; roadmap and tech-stack amendments merged | **Partial** | ADR-001 accepted 2026-09-16; amendments in `ce076d7` | Merged to `main` in PR #3 (2026-09-17). Sprint 1.3 batches 1–7 merged in PR #4, and the system-run fixes in PR #5 (2026-09-18); batch 8 goes in the next PR. The first Sprint 1.2 CI run failed only at the Docker build (`golang:1.25` against `go.mod` 1.26); that is fixed, and a test catches the drift. CI now also fails on a skipped test, so a green run cannot rest on skipped evidence. **To confirm:** the CI result on GitHub. The repository is private, so it cannot be read from here, and the product owner reports it |
| 2 | Session → stand-in evidence → gates → `score-stub-v0` → policy → decision → Identity Block `ACTIVE`, reproducibly, with reason codes and versions | **Met** | `internal/e2e` (dev tag) — see [below](#item-2-end-to-end) | — |
| 3 | Every legal and illegal transition test generated and green for 1A FSMs | **Met** | `internal/schemacheck` conformance suite: 11 machines, 715 state/trigger pairs, 102 legal. The reverse parity check fails if a machine's package is left out of the suite | — |
| 4 | Audit chain verifies; checkpoints issued; no PII in events, audit or logs (PII lint + log scan) | **Met** | Chain verification in every domain suite and E2E. Checkpoints are issued by the running gateway: its `audit-checkpoints` job signs each tenant's chain on its cadence, and `TestTheGatewayRunsOnboardingWithoutBeingDriven` verifies one over the API and acknowledges it (Sprint 1.3 batch 5). `scripts/lint-pii.py` in CI polices the log calls in source. The logs a running service writes are scanned in CI's dev-tag step: `TestTheGatewayLogsNothingPersonal` runs five fixtures through the assembled gateway at debug level and requires every line to be structured, free of fixture identifiers, free of PII-shaped keys, and free of Aadhaar-, PAN-, phone-, email-, passport- and date-shaped values; the fixture catalogue's E2E run is scanned the same way. Reintroducing the raw provider error in the worker's log fails both (Sprint 1.3 batch 6) | — |
| 5 | AES envelope for all P2/P3 data; no plaintext PII columns; no key material in DB or repo | **Met** | Envelopes: OVD claims (C2), raw documents (STREAM), block claims (C3), biometric templates (C4). `TestNoColumnHoldsPlaintextPersonalData` flags any unreviewed PII-shaped column (a planted `identity_blocks.legal_name` failed it). DEKs are stored wrapped; KEKs, digest keys and the platform signing key live only in keyring files under `SECRETS_PATH`. `scripts/scan-secrets.py` runs in CI and `verify.sh` over every file git tracks or would add: private key blocks, key-file extensions, API keys, provider tokens, passworded connection strings and high-entropy values. Its self-test runs first, and a planted OpenSSH key, `.key` file and passworded DSN each failed it (Sprint 1.3 batch 6). One reviewed exception: the RFC 8032 test vectors | — |
| 6 | Idempotency, concurrency and failure-path tests (T-FR-01…05, 11, 12) green | **Met** | T-FR-01: `TestAnUnavailableDocumentProviderEndsInReview` (document provider exhausted, then MANUAL_REVIEW) and `TestExhaustedAttemptsAreInsufficientEvidence`. T-FR-02, 03, 04, 05 in `internal/e2e` (T-FR-04: three liveness attempts, then REJECTED `LOW_QUALITY`; retry rules in `TestALowQualityFindingIsRetriedWithinTheCap`). T-FR-11, 12 in `verification/worker_test.go`. Idempotency and concurrency: replay tests in every store, API retries answered from the record, `TestConcurrentAdvancesSettleOnOneOutcome`, kernel soak tests. Concurrent onboardings of one person (found by the 2026-09-18 system run): subject reservation, `TestTwoOnboardingsOfOnePersonAtOnceVerifyOnlyOne`, `TestConcurrentReservationsLeaveExactlyOneHolder`, `TestADuplicateCanBeVerifiedOnceTheHolderIsRejected`, `TestWithoutADuplicateCheckThePersonIsStillReservedBeforeDeciding`; eight mutations caught; the system run re-done on a fresh database, 54 of 54 checks (Sprint 1.3 batch 8) | — |
| 7 | Security review: authz matrix tests, BOLA suite, forbidden-endpoint check | **Met** | Authz matrix: `internal/authz` tests. BOLA (T-AZ-02): `TestEveryObjectRouteHidesAnotherTenantsResources`, generated from the route table; each object route answers another tenant exactly as it answers a missing resource and changes nothing, and removing a tenant filter fails it. Forbidden endpoints (T-API-02) over `ukyc.yaml`. Every route classified in one protection table, applied before parameter parsing | Not in Phase 1A by product-owner decision (2026-09-17): `ovd-uploads` and `osv-review` move to the Phase 4 mock ecosystem; `capture-challenges` stay Phase 1B. Request bodies are not schema-validated at the edge; the domain refuses bad values |
| 8 | Documentation updated to as-built; known issues recorded | **Met** | Implementation notes in 03, 09, 10 (§30.4, §30.10, §30.15), 11 and 02; sprint plans with a practical note per batch; this record | — |
| 9 | Explicit acceptance by the product owner | **Open** | — | Requested once item 1 is closed: the branch pushed, when the product owner asks, and CI green on GitHub |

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
