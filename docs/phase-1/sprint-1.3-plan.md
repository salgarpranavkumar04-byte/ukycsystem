# uKYC — Phase 1A: Sprint 1.3 Plan

**Phase:** 1A — Core Onboarding Skeleton
**Sprint:** 1.3 — Gate 1A closure
**Depends on:** `sprint-1.2-plan.md` (complete), [`gate-1a-record.md`](gate-1a-record.md)
**Pace assumption:** heavy (6–8 h/day of driven sessions)

## Sprint Goal

Close every open or partial Gate 1A item in the gate record, then ask the product owner for acceptance.
This sprint adds no new product capability beyond what the gate checklist requires.

## Sprint Backlog (execution order)

| Batch | Gate item | Delivers |
|---|---|---|
| 1 | 4 | **Audit checkpoints (§30.20).** Signed per-tenant chain checkpoints and checkpoint acknowledgment (T-AU-06); `trustctl audit verify` checks a chain against its checkpoints ✅ |
| 2 | 7 | **Tenant API for Phase 1A (§34).** OpenAPI paths and strict-server handlers for sessions (create, get, cancel), onboarding consents, document receipt, capture submission, review (resolve, re-check, re-score) and identity blocks (get, suspend, reinstate, close, revoke). All go through authentication, the authz table and Idempotency-Key ✅ |
| 3 | 7 | **BOLA suite (T-AZ-02).** Every object route, called across tenants, answers 404, and the suite is generated from the route table so a new route cannot skip it ✅ |
| 4 | 6 | **T-FR-04.** UNKNOWN(LOW_QUALITY) findings are retried as new attempts within the cap before they stand. The document-source-unavailable variant of T-FR-01 produces exhaustion evidence ✅ |
| 5 | — (known issue 4) | ✅ **Runtime wiring.** The gateway starts the outbox relay, check workers and the sweepers (session and review expiry, consent expiry, reference expiry and destruction, block archive and purge). A dev-only entry point wires the stand-ins; the gateway binary never imports them |
| 6 | 4, 5 | ✅ **CI controls.** A secret scan of the repository, and a scan of the service logs captured during the E2E run for fixture identifiers and PII-shaped values |
| 8 | 6 | ✅ **Concurrent duplicate onboarding** (added 2026-09-18, from the system run). Subject reservation at the duplicate check, before deciding and before a reviewer's VERIFIED; release on discard; conflicts classified and routed. KYC change propagation designed for Phase 1B ([18](18-kyc-change-propagation.md), ADR-026) |
| 9 | 1, 4–7 | ✅ **Evidence cannot be skipped.** `scripts/go-test.sh` and `scripts/test-report.py` run the test suites for `verify.sh` and CI, and fail on a skipped test as well as a failed one (one reviewed exception, the scoring helper process). CI installs golangci-lint for the depguard negative test instead of letting it skip |
| 7 | 1, 9 | **Gate 1A review.** Re-run the checklist; merge the Phase 0 PR and this branch with CI green on GitHub; sprint review and retrospective; request explicit acceptance. *Checklist re-run, review and retrospective done; the push waits on the product owner* |

**Practical note on Batch 1.**

- **Checkpoints are built as described in [10 §30.20](10-state-machines.md#3020-audit-record-and-checkpoint).**
  - `trustctl keyring platform` generates the `registry_ops` key.
  - `trustctl audit verify` checks every checkpoint against a pinned key and warns when no key is pinned.
  - Scheduling the issuer is batch 5.
- **A Sprint 1.1 defect found on the way.** Audit records with no domain event behind them were written
  with Go's zero time, year 0001: decryption audits, discarded late results, checkpoint records. The
  chain still verified, because the wrong time was hashed consistently, so nothing noticed. The
  checkpoint cadence test found it. Those records now take the database clock, and a test of their time
  failed before the fix. Rows already written that way exist only in development databases.
- **Tests cover the attacks that matter.** Each was confirmed by a mutation:
  - a checkpoint verified under an unpinned key
  - columns changed after signing, consistently with the chain
  - a record rewritten with every later hash recomputed, so the chain verifies on its own
  - an owner-level rewrite after the checkpoint (simulated as the migrator with triggers disabled)
  - a wrong echoed head
  - an idle tenant checkpointed repeatedly
- **Two mutations first survived.** The forgery tests had broken the chain as well as the columns, so
  either check alone caught them. They now isolate each check.

**Practical note on Batch 2.**

- **Nineteen routes from §34.2 groups A and B plus the audit routes.** Each is backed by services already
  built: the OpenAPI spec, the generated strict server, and handlers in `internal/api` with no rules of
  their own. The implementation notes and deviations are recorded in
  [12 §34.2](12-api-contract.md#342-endpoint-groups).
- **`internal/testenv` builds the whole stack** with scripted providers, for tests at the system's edges.
  A lintcheck test keeps it out of the gateway binary's dependencies.
- **Tests go over HTTP with real API keys.**
  - Refusals come before any parsing.
  - An institution onboards a customer end to end, and a reviewer's claim read is audited under
    `USE_CDD_REVIEW`.
  - Retries are answered from the idempotency record, and a reused key is refused.
  - A reviewer resolves a session; a creator acting as reviewer and resolution without reasons are refused.
  - Block lifecycle works by role.
  - An institution verifies its own audit checkpoint from the records the API pages to it, against its
    pinned key, then acknowledges it.
- **Mutation checks.** Five mutations of the protection layer were each caught: no authorization, no
  idempotency, an unclassified route served, protection after parameter parsing, a route marked public.
  The unclassified-route mutation first survived and got a direct unit test.
- **Two things the tests surfaced.**
  - Request bodies are not schema-validated at the edge; the domain refuses bad values with a precise
    reason. Recorded as an open hardening item.
  - `PolicySet` needed a safe way to add a tenant's policy at runtime.

**Practical note on Batch 3.**

- **The suite is generated from `api.Routes`.** Every object route is called by another tenant whose key
  holds every role, so authorization cannot be what refuses it. Each call must answer 404 `NOT_FOUND` with
  the same code and message shape as a resource that does not exist. The owner's session, block, consents,
  documents, decisions, checkpoint acknowledgments and audit chain must be unchanged afterwards.
- **A new object route cannot slip past it.** A POST route with no request body in the suite's table fails
  the suite, and the classification test requires every parameterised route to be marked as an object
  route.
- **Mutation checks.** Removing the tenant filter from the session, document, block or checkpoint read
  failed the suite with a 200 or 422. Removing it from the unit's row lock alone did not: the applier's
  conditional update is tenant-scoped too, so a lock without the filter still finds no row to change. That
  is two layers of the same control, recorded rather than removed.

**Practical note on Batch 4.**

- **T-FR-04.**
  - An UNKNOWN with a reason another attempt can change is retried as a new attempt within the cap, in the
    same unit that records the finding. Phase 1A's only such reason is `LOW_QUALITY`.
  - The UNKNOWN stands as evidence while the retry waits, and the next finding supersedes it. At the cap
    the last UNKNOWN is final and the policy decides; the development policy rejects `LOW_QUALITY`.
  - An inconclusive score or a FAIL is not retried: another attempt would say the same thing.
  - End to end, `fx-lowquality-007` now takes three liveness attempts before it is rejected.
- **T-FR-01 in this architecture.** An unavailable document *provider* means the core document checks
  are exhausted: exhaustion evidence UNKNOWN(`PROVIDER_UNAVAILABLE`) is recorded, the session proceeds, and
  the decision goes to MANUAL_REVIEW. A document *source* that does not answer a pull is a different case:
  the API answers 503 `DEPENDENCY_UNAVAILABLE` (retryable), records nothing, and the session keeps waiting
  for a document until its TTL.
- **Mutation checks.** No retry, a retry past the cap (also refused by the attempt-cap constraint), and
  retrying every UNKNOWN were each caught.

**Practical note on Batch 5.**

- **The system is assembled in one place.** `internal/service` builds it — keyring, digest keys, platform
  signer, blob store, OVD services, checks, scoring, policy, blocks, consents, biometric references,
  orchestrator, checkpoint issuer, API handlers — and `internal/gateway` runs it: configuration,
  connections, HTTP server, background work, shutdown. `cmd/api-gateway` is now ten lines.
- **Setting `SECRETS_PATH` turns the onboarding API on.** Without it the gateway serves its health check
  and every route answers `DEPENDENCY_UNAVAILABLE`, as before. With it, `ENV`, `BLOB_PATH` and
  `POLICY_PATH` are required, and missing trust material stops the start with the command that creates
  it. A gateway that came up without its keys would fail every request instead of saying why once.
  `trustctl keyring digest` is the new command for the HMAC keys.
- **What runs in the background.** One outbox consumer, `check-worker`, runs each requested check and
  advances the session when a check ends; eleven timer jobs sweep the rest — the session driver, check
  leases, session and review expiry, consent expiry, reference expiry and destruction, block archive and
  purge, raw-material purge, audit checkpoints, and the idempotency sweep. Each job recovers from a panic
  and logs the error's classification, never its message.
- **A sweep carries on past an item it cannot move.** Pages are keyed by id rather than by due time, so a
  record that always fails cannot starve the ones behind it, and one run is bounded to 2000 items. A lost
  race, an illegal transition and a legal hold are ordinary and not reported.
- **Background work can be scoped to a set of tenants** (`outbox.Config.Tenants`, `service.Settings.Tenants`).
  A deployment leaves it empty and handles every tenant; it is what lets the real relay and sweeps run in a
  test against the shared development database without moving another test's records.
- **The development binary is separate.** `cmd/api-gateway-dev` (dev tag) installs the stand-ins through
  `internal/devwiring` and has a `seed-standin-issuer` command that registers the stand-in document issuer
  in the `DOCUMENT_ISSUER` trust list as a dev key, over `MIGRATE_DSN`. The lintcheck test now also
  requires that the wiring and the dev entry point compile to nothing without the tag, and that the
  gateway binary depends on neither.
- **Tests.** An assembled gateway carries a session from a document pull to a verified Identity Block over
  HTTP with nothing driving the domain, issues and signs an audit checkpoint the tenant then acknowledges,
  and expires an abandoned session by itself. Sweep paging, tenant scoping and the per-run bound are tested
  directly.
- **A defect the tests found.** A run that failed while the process was shutting down was logged as work
  done. It now reports nothing for a shutdown and never counts a failed run as progress.
- **Mutation checks.** Six, each caught: the relay not running requested checks; no checkpoint job; no
  expiry job; a sweep stopping at the first failing item; every error treated as a lost race; the per-run
  page bound removed.
- **Known limits, recorded rather than hidden.** Policies load at start, so a new institution needs a
  restart. The gateway loads one digest key version. An ended block is archived at the next sweep, which
  holds only because Phase 1A has no credentials to outlive it. Compose empties `SECRETS_PATH` for the
  container, because the keyring, blobs and policies are host paths it cannot read.

**Practical note on Batch 6.**

- **Secret scan.** `scripts/scan-secrets.py` runs in CI and in `verify.sh` over every file git tracks or
  would add, since `verify.sh` runs just before a commit. It checks:
  - private key blocks and key-file extensions
  - uKYC API keys, with entropy required in the secret, so a test's placeholder is not a finding
  - AWS, GitHub, Google, Slack and Stripe tokens, and signed JWTs
  - connection strings with any password other than the documented local one
  - high-entropy values that look like encoded bytes rather than words
- **Keeping the scan honest.** Its self-test runs first, so a detector that stops matching fails the build
  rather than reporting a clean tree.
  - A planted OpenSSH key, `.key` file and passworded DSN were each caught.
  - The first run flagged long identifiers and document anchors. The heuristic was tightened so that only
    mixed-case runs with a real share of digits count, rather than allowlisting the findings.
  - One reviewed exception, with its reason in the script: the RFC 8032 test vectors. An exception whose
    file disappears is itself a finding.
  - A unit test's placeholder DSN password was removed rather than excused.
- **Log scan.** `requireCleanLogs` reads a JSON log capture. Every line must be structured. It must not name
  a fixture subject or document, carry a PII-shaped key, or hold a value shaped like an Aadhaar number, PAN,
  phone number, email address, passport number or bare date. UUIDs and timestamps are removed first, so
  structural ids cannot match by accident.
  - It runs on the fixture catalogue's E2E capture, and on `TestTheGatewayLogsNothingPersonal`. That test
    puts five fixtures (verified, rejected twice, review twice) and a refused request through the
    assembled gateway at debug level: server, relay, workers and sweeps.
  - It has its own test of planted lines.
  - Reintroducing the Sprint 1.2 defect, the worker logging the raw provider error, failed both captures.

## System Run (2026-09-18)

After the push, the whole system was run the way it would be deployed.

- **Environment.**
  - A fresh database, migrated from zero through all 15 migrations, then fully down and up again.
  - Keys generated with `trustctl`.
  - Two institutions, each with its own policy file and four API keys.
  - The stand-in issuer registered with `api-gateway-dev seed-standin-issuer`.
  - The real `api-gateway-dev` process, driven over HTTP.
- **Unit and integration suites first.**
  - Standard build: 35 packages, 516 tests. Dev tag: 37 packages, 545 tests. No failures.
  - Two skips, both explained. One is a helper that runs only as a subprocess. The depguard negative test
    skips when `golangci-lint` is not on `PATH`, and passes when it is.

**Exercised and passing** (69 checks):

- Edge protection: no key, a forged key, authentication before validation, role refusals, a missing
  Idempotency-Key, an unknown route.
- Every fixture outcome: VERIFIED, five rejections, four reviews, and a document source that never answers.
- Idempotent replay; a key reused with a different body; cancellation.
- Manual review: refused to the wrong role and without reasons, then resolved to VERIFIED.
- Duplicates: detected within a bank, and not detected across banks (the index is institution-scoped).
- Six cross-tenant attempts, each answered 404 and leaving nothing changed.
- The block lifecycle, including an illegal transition refused.
- Audit export, with no fixture identifiers.
- Background work:
  - a session left mid-flow survived a graceful stop and finished after the restart
  - the expiry and archive sweeps
  - a signed checkpoint for each bank, issued on the default cadence
- `trustctl audit verify` against the pinned key for both chains. A wrong key was refused and so was a
  wrong head hash.
- Tamper detection: an owner-level rewrite of one record, with triggers disabled, was reported at exactly
  that record. The runtime role cannot update or delete audit rows at all.
- Every log line of three runs scanned, with no fixture identifiers or PII shapes.
- The production binary serves the API, links no stand-in package, and refuses a document pull with a
  retryable 503.

**Defects the run found.**

- **Fixed: a document-source timeout dropped the connection.** The pull's deadline equalled the server's
  write timeout, so the correct 503 was prepared just after the server had closed the connection. The
  tests serve the handler without the server's timeouts and could not see it.
  - The pull now has 5 s (`api.SourceFetchTimeout`).
  - A test holds it at least 3 s inside `server.WriteTimeout`.
  - Re-run: 503 in about 5 s.
- **Fixed: `LOG_LEVEL` was required but never applied** (a Phase 0 defect). The service always logged at
  INFO. The level is now applied, and an unknown value stops the start.
- **Fixed in batch 8: concurrent onboardings of one person.** Five simultaneous onboardings of the same
  person at one bank all passed the duplicate check, because none had activated a block yet, and all were
  decided VERIFIED.
  - Activation's uniqueness guard held (one ACTIVE block), but the other four sessions were stuck in
    `DECISION_MADE`. That was Sprint 1.2's known issue, now shown to be reachable with ordinary traffic.
  - The sweep treated the duplicate `CONFLICT` as a lost race, so nothing reported them.
  - The product owner chose detection at the earliest authoritative check, with explicit routing (below).
  - Re-run on a fresh database: one VERIFIED; four in MANUAL_REVIEW, each naming its kind of duplicate; a
    reviewer's VERIFIED refused with `DUPLICATE_BLOCK_FOUND`; REJECTED accepted. 54 of 54 checks.

**Practical note on Batch 8.**

- **Subject reservation** ([02 §7.2](02-identity-blocks-and-reliance-graph.md#72-contents)).
  - A new customer's duplicate check claims the person for the session's provisional block. The block
    takes the lookup index through a new self-transition, `reserve_subject`, and the existing unique index
    makes the claim atomic.
  - The session reserves again immediately before deciding, because a policy may not run the check, or may
    accept it UNKNOWN. A conflict there is decided as a duplicate (`policy.Input.SubjectConflict`).
  - It reserves again before a reviewer's VERIFIED; a conflict refuses the resolution with
    `DUPLICATE_BLOCK_FOUND`.
  - A VERIFIED decision is therefore only ever recorded while the person is held. The rule that a VERIFIED
    decision is never superseded (§30.19) stands unchanged.
- **Release.** A discarded block clears its index; migration 000016 makes that a database rule.
- **Classification.** Four kinds, each a reason code on the finding and the decision:
  `DUPLICATE_CONCURRENT_ONBOARDING`, `DUPLICATE_EXISTING_IDENTITY`, `DUPLICATE_KYC_CHANGE_SUSPECTED` and
  `DUPLICATE_PRIOR_RELATIONSHIP_ENDED`. Phase 1A routes all four to manual review. The change and reuse
  routes are Phase 1B ([18 §C.2](18-kyc-change-propagation.md#c2-routing-a-second-onboarding-of-a-known-person)).
- **Kernel.** An initial state may now loop on itself (§30.0 rule 5). Entering it from another state is
  still refused, and tested both ways. Conformance: 11 machines, 715 state/trigger pairs, 102 legal.
- **Visibility.** The session driver no longer files a duplicate under "lost race"; it is reported.
- **Tests.**
  - Unit tests: first reservation holds; release on discard; eight concurrent reservations leave exactly
    one holder; each classification; no second person on one block; the database's discard rule.
  - End to end, with real stand-ins and a deterministic interleaving: two onboardings of one person with
    both duplicate checks run before either decides; a duplicate verified once the holder is rejected; a
    policy with no duplicate check still reserving before deciding.
- **Mutation checks.** Eight, all caught: no reservation at the check; none before deciding; `Decide`
  ignoring a conflict; none at review; no release on discard; a reservation overwriting another person's;
  every holder classified as concurrent; a duplicate treated as a lost race.
- **KYC change propagation** is designed for Phase 1B in [18](18-kyc-change-propagation.md) (ADR-026,
  epic P1.14, OD-18 to OD-22). No code: it depends on credentials, the issuer's signing key, the verifier and
  reliance links.

**Practical note on Batch 9.**

- **Why.** About ten integration test packages skip when their database is unreachable, and the depguard
  negative test skips when golangci-lint is not on `PATH`. The system run showed the second one skipping in
  a plain run, and CI likely did the same: its lint action does not leave the binary on `PATH`. A
  misconfigured CI database would have turned the gate's evidence into skips under a green build.
- **What changed.** Every run now goes through `go test -json`. The report prints failed tests with their
  output, build errors with their location, and every skip with its reason. It fails on anything outside a
  one-entry allowlist that states why the entry is there.
- **How it was checked.** It fails on an unexpected skip, a failing test, and a real compile error in a
  temporary package; it passes a clean run. CI pins golangci-lint v2.13.2 for the tests, because its
  `go.mod` needs Go 1.26, which is what this repository's `go.mod` gives the job.

## Decisions From the Product Owner (2026-09-17)

| Decision | Answer |
|---|---|
| Orchestrated holder biometric enrollment | **Moved to Gate 1B** with P1.12, the liveness contract adapter. The current engine path is still to be asked for before P1.12. |
| `ovd-uploads`, `osv-review` | **Moved to Phase 4 (mock ecosystem)**, where customer-uploaded documents and the institution OSV review path are built with the mock sources. |
| `capture-challenges` | **Stay in Phase 1B.** Single-use tokens are 1B in the §29 inventory, and the transfer's single-capture holder verification depends on them. |
| Pushing the Sprint 1.3 branch | **Not yet.** It is pushed when the product owner asks. *Pushed 2026-09-18 at the product owner's request; batches 1–7 merged in PR #4, the system-run fixes in PR #5.* |
| Concurrent duplicate onboarding (2026-09-18) | **Detect at the earliest authoritative check**, with an atomic reservation and explicit routing (concurrent duplicate, existing identity, suspected KYC change, unknown). A later session never replaces a VERIFIED decision |
| KYC change propagation (2026-09-18) | **New requirement.** Designed for Phase 1B ([18](18-kyc-change-propagation.md), ADR-026 proposed); built in P1.14 after Gate 1A |

## Definition of Done (Sprint 1.3)

- [ ] Every Gate 1A item in `gate-1a-record.md` is *met*, with its evidence named (7 of 9; items 1 and 9 wait on the push)
- [ ] CI green on GitHub for the merged branch
- [x] `docs/phase-status.md` updated
- [ ] Product-owner acceptance recorded

## Sprint Review

**Delivered (2026-09-18):** batches 1–6, and batch 7 up to the push. Commits `f8b773e`, `487744c`,
`88cbf79`, `0b0d609`, `b37545e` (docs), `1c7f7e5` (decisions), `9af74d2`, `6036fd8`, and the review commit.

- **Gate 1A.** 7 items met, 1 partial, 1 open. Item 1 needs this branch on GitHub with CI green; item 9 is
  the product owner's acceptance, asked for once item 1 closes.
- **Checklist re-run.** Every test and script the gate record cites exists and passes under `verify.sh`,
  which now mirrors every CI step, including the secret scan.
- **What the gateway is now.** An institution can onboard a customer over HTTP against a running gateway
  that does its own work: checks run off the outbox, sessions advance and expire, blocks archive and
  purge, and each tenant's audit chain is signed on its cadence.
- **Scale.**
  - 15 migrations.
  - 19 API routes, each protected from one route table.
  - 35 packages in the standard test run, plus the stand-in and end-to-end suites under the dev tag.
- **Defects found this sprint in code that had already been committed.**
  - Audit records with no domain event behind them were dated year 0001 (batch 1).
  - The Docker image's Go version had drifted from `go.mod`; found by CI, now held by a test.
  - A job that failed during shutdown was logged as work done (batch 5, found as a flaky test).
  - Three stale file copies had been committed by `git add -A` (batch 7); now refused by `verify.sh`.
- **Carried forward, recorded rather than hidden.**
  - Request bodies are not schema-validated at the edge.
  - Outbox messages for topics without consumers accumulate.
  - A duplicate found at activation leaves the session in DECISION_MADE.
  - Policies load at start.
  - The gateway reads one digest key version.

## Retrospective

- **What went well.**
  - Testing the assembled gateway, not just its parts, found things the part tests could not: the shutdown
    logging defect, and that background work sweeping every tenant would move other tests' records. That
    second finding is why background work can be scoped to tenants.
  - Mutation checks again caught tests that passed without testing anything, and proved the new scans
    fire on real output. Reintroducing an old defect is the most convincing mutation there is.
  - Tightening a noisy scanner rather than allowlisting its noise left one reviewed exception instead of
    dozens.
- **What went badly.**
  - The gate record's status counts drifted once and had to be corrected. Counts are now recomputed from
    the table when they change.
  - Stray file copies were committed twice before a check stopped it. A process defect that recurs gets
    a check, not a reminder.
  - The Sprint 1.2 retrospective said to run CI on GitHub before the gate review. It has not run for Sprint
    1.3, because the push was deferred. The branch has been verified locally, but a difference only CI
    can show (the latest golangci-lint, the Docker build) would now surface at the gate.
- **Change for the next sprint.**
  - Push and run CI once mid-sprint, as soon as the product owner allows it.
  - Keep turning each recurring process defect into a `verify.sh` check.

## Out of Scope

Everything in Phase 1B, including orchestrated biometric enrollment if the decision above is accepted.
