# uKYC Phase 1 — Testing Strategy

> **Status:** Accepted 2026-09-16 — implementation baseline. See [README](README.md). Tooling follows `docs/identity-gateway-tech-stack.md` §11.

## 42. Testing Strategy

### 42.1 Levels and Tooling

| Level | Scope | Tooling | Runs in CI |
|---|---|---|---|
| Unit | Pure functions: canonicalisation, crypto wrappers, policy `Decide`, scoring stub, authz table, FSM tables | `testing` + `testify` | Every push |
| Property | FSM command sequences, scoring bounds, gate dominance, nonce uniqueness, commitment independence | `pgregory.net/rapid` | Every push |
| Integration | Repositories, kernel transactions, triggers, roles, outbox, sweepers | Real PostgreSQL 18 + Valkey 9 service containers (Phase 0 CI pattern) | Every push |
| Contract | OpenAPI validation of handlers; Liveness Provider Contract v1 conformance; signing-agent and trust-signer contracts | `kin-openapi` middleware in tests; conformance suite | Every push (stand-ins); nightly (engine adapter, if configured) |
| End-to-end | Flows A–F across core, two signing agents, trust signer, stand-ins | Docker Compose test profile | Every PR to `main` |
| Security | Negative authz/BOLA suite, forbidden-endpoint grep, PII-lint of schemas and captured logs, secret scan | Go tests + CI scripts | Every PR (`gosec` / `govulncheck` join in Phase 2 per tech stack) |
| Golden vectors | RFC 8785 (JCS), RFC 8032 (Ed25519), uKYC credential/status/receipt vectors | Checked-in fixtures | Every push |

**Rules:**

- No test uses real personal data or real-looking national identifiers (fixtures `fx-*`).
- Stand-in fixtures are deterministic.
- Clocks are injected only in unit tests; integration tests use PostgreSQL time, with `SET LOCAL` offsets via a test helper function.

### 42.2 State Machines (T-SM)

| ID | Test | Method |
|---|---|---|
| T-SM-01 | Every legal transition succeeds | Generated from the Go transition tables for all 21 FSMs; each row exercised with a satisfying fixture |
| T-SM-02 | Every illegal transition fails with `ILLEGAL_TRANSITION` and no side effects | Generated full cross-product (state × trigger) minus legal rows |
| T-SM-03 | Terminal states are immutable | For each terminal, all triggers rejected |
| T-SM-04 | Guard failures return `PRECONDITION_FAILED` and write nothing (no event, audit, outbox) | Fixture violates each guard |
| T-SM-05 | Concurrent transitions are safe | N goroutines apply competing commands; exactly one succeeds, others get `CONFLICT`; final version = initial + 1 |
| T-SM-06 | Duplicate commands are idempotent | Same `command_id` / Idempotency-Key replayed → identical response, one event |
| T-SM-07 | Atomicity | Fault injection after state update and before the audit insert → full rollback |
| T-SM-08 | DB `CHECK` constraints equal Go tables | Introspect constraints; compare sets |
| T-SM-09 | Cascades | Block suspend/revoke/close cascades to credentials, references, links exactly per [02 §7.4](02-identity-blocks-and-reliance-graph.md#74-lifecycle-and-cascades) |
| T-SM-10 | Sweepers are idempotent under concurrency | Two sweeper instances; no double transitions |
| T-SM-11 | No credential row without a completed issuance job | Attempt direct insert → trigger rejects (I1) |
| T-SM-12 | Random command sequences preserve invariants I1–I14 | `rapid` state-machine test over sessions, transfers, consents |

### 42.3 Credential Signatures and Trust (T-SIG)

| ID | Test |
|---|---|
| T-SIG-01 | RFC 8785 and RFC 8032 vectors pass; uKYC golden credential verifies |
| T-SIG-02 | Modified credential (any byte of `signed`) → `INVALID` |
| T-SIG-03 | Wrong issuer (`hdr.issuer_institution_id` ≠ key owner) → `INVALID` |
| T-SIG-04 | Wrong key / wrong purpose key (status-signing key used for credential) → `INVALID` |
| T-SIG-05 | Historical key after planned rotation → credentials receipted before retirement remain `VALID` |
| T-SIG-06 | Compromise window: receipt `log_seq` below / within / at-or-above the window → `VALID` / `SUSPECT` / `INVALID` |
| T-SIG-07 | Missing, invalid, mismatched or ahead-of-snapshot receipt → `INVALID` / `UNKNOWN` |
| T-SIG-08 | Non-canonical input, duplicate keys, floats, non-NFC strings from a non-assembler → rejected |
| T-SIG-09 | Snapshot rollback or fork → `TRUST_SNAPSHOT_ROLLBACK` |
| T-SIG-10 | `alg` mismatch between header and registry → `INVALID` |
| T-SIG-11 | Dev-environment credential presented to a test-environment verifier → `INVALID` |
| T-SIG-12 | Cross-context replay (status-list signature bytes as credential signature) → `INVALID` |
| T-SIG-13 | Signing agent refuses wrong context, foreign institution, schema-invalid payload, over-rate requests |
| T-SIG-14 | Key registration without institution-admin co-signature, or with a reused nonce → rejected |
| T-SIG-15 | Signing-log reconciliation flags a signature without receipt and a receipt without signature |
| T-SIG-16 | Verifier module import boundary: `depguard` fails the build if `verifier` imports `domain/*` or DB packages |

### 42.4 Encryption (T-EN)

| ID | Test |
|---|---|
| T-EN-01 | Encrypt/decrypt round trip for every payload class |
| T-EN-02 | Bit-flip in ciphertext, tag, nonce, wrapped key → failure |
| T-EN-03 | Wrong DEK or wrong KEK version → failure |
| T-EN-04 | Ciphertext moved to another row, field, tenant or schema version → failure (AAD) |
| T-EN-05 | Nonce uniqueness property over 10⁶ encryptions |
| T-EN-06 | KEK rotation: rewrap job, old rows decrypt, old KEK destroyed only when unreferenced |
| T-EN-07 | STREAM chunks: reorder, truncate, extend → failure |
| T-EN-08 | Purge: blob deleted, DEK destroyed, decrypt fails; blob-delete failure retries and alerts |
| T-EN-09 | Unwrap denied for wrong purpose of use or principal (every row of [07 §22.7](07-encryption.md#227-decryption-authorization)) |
| T-EN-10 | No key material in DB schema, logs or error messages (introspection + log capture scan) |
| T-EN-11 | `crypto/rand` failure injected → operation fails closed |
| T-EN-12 | Per-claim commitments: disclosing claim *i* does not enable recomputation of claim *j* commitment; wrong salt fails |

### 42.5 Transfer (T-TR)

| ID | Test |
|---|---|
| T-TR-01 | Consent denied → `CONSENT_DENIED`; no challenge issued |
| T-TR-02 | Fresh liveness fails → `LIVENESS_FAILED`; no match executed (spy) |
| T-TR-03 | Holder mismatch → `HOLDER_MISMATCH`; two evidence records share `capture_id` |
| T-TR-04 | Signature invalid → `CREDENTIAL_SIGNATURE_INVALID`; no consent requested |
| T-TR-05 | Credential expired → `CREDENTIAL_EXPIRED` |
| T-TR-06 | Credential revoked before selection, after validation, and between pre-disclosure and authorization → correct terminal each time |
| T-TR-07 | RP policy rejects (issuer not accepted, reliance basis) → `POLICY_REJECTED` |
| T-TR-08 | Successful delivery: claims materialised under the RP KEK; commitments verify; presentation receipt audience = RP |
| T-TR-09 | No biometric request before `CREDENTIAL_VALIDATED` (provider spy count = 0) |
| T-TR-10 | Trust snapshot stale → retries → `INCONCLUSIVE` |
| T-TR-11 | Status list stale → retries → `INCONCLUSIVE` |
| T-TR-12 | Reference expired, or UNKNOWN ×3 → `INCONCLUSIVE` |
| T-TR-13 | Split capture (`same_frames_as_liveness=false`, multiple faces) → `LIVENESS_FAILED` |
| T-TR-14 | Challenge replay, expired challenge, or duplicate capture digest → rejected |
| T-TR-15 | Consent revoked before authorization → `CONSENT_REVOKED` |
| T-TR-16 | Consent withdrawn during `DELIVERY_PENDING` → `AUTHORIZATION_REVOKED`; nothing materialised |
| T-TR-17 | Presentation receipt signer unavailable → retries; TTL → `EXPIRED` |
| T-TR-18 | RP never retrieves → `DELIVERY_EXPIRED` |
| T-TR-19 | Delivered credential replayed to Bank C intake → `REUSE_INTAKE_FAILED` |
| T-TR-20 | RP projection before `HOLDER_VERIFIED` never reveals credential status, issuer or reason (table-driven over all terminal states) |
| T-TR-21 | Disclosed claims exactly equal consent scope; extra requested names ignored |
| T-TR-22 | Lineage throttle after 5 failures; issuer notice contains no RP identity |
| T-TR-23 | Issuer tenant events, audit and notices contain no RP identity for a completed transfer |
| T-TR-24 | `LINK_ONLY` transfer delivers no claims and links an existing block |
| T-TR-25 | PortableCredential schema contains no score, tier, decision, block id or subject reference fields |

### 42.6 Consent (T-CN)

| ID | Test |
|---|---|
| T-CN-01 | RP principal cannot capture or grant consent (API and domain) |
| T-CN-02 | `GRANTED` impossible without `HOLDER_VERIFIED` in the same transaction |
| T-CN-03 | Consent reuse across transfers → `ALREADY_CONSUMED` |
| T-CN-04 | Expiry at grant, authorization, release |
| T-CN-05 | Purpose or recipient mismatch at intake → FAIL |
| T-CN-06 | Rendered-text digest mismatch → 422 |

### 42.7 Graph (T-GR)

| ID | Test |
|---|---|
| T-GR-01 | Unauthorised traversal: cross-tenant block, link and relationship requests → uniform 404 |
| T-GR-02 | Revoked edge: router stops notices; reinstatement blocked if upstream revoked |
| T-GR-03 | Non-transitive: A→B reliance, then B issues on reliance; C's default policy rejects; no A→C link or notice path exists |
| T-GR-04 | Enumeration resistance: scanner over all routes with random ids → no difference in status codes or body shape; timing within tolerance |
| T-GR-05 | False edge suspension and revocation (Flow F all three triggers) |
| T-GR-06 | Direct link insert without valid basis → trigger rejects; no API route exists |
| T-GR-07 | Issuer blindness: after N reuse links, issuer tenant has no rows, counts or notices revealing reliers |
| T-GR-08 | Notice routing for revoke, suspend, supersede, key compromise |
| T-GR-09 | Link expiry and renewal by later presentation |

### 42.8 Liveness Integration (T-LV)

| ID | Test |
|---|---|
| T-LV-01 | Provider timeout → attempts → `UNKNOWN(PROVIDER_UNAVAILABLE)` |
| T-LV-02 | Provider UNKNOWN-class signals (blur, no face) → evidence `UNKNOWN(LOW_QUALITY)`, not an error |
| T-LV-03 | Model id, version and weights digest propagate to evidence and PortableCredential provenance |
| T-LV-04 | Initial-KYC context produces `LIVENESS(INITIAL_KYC)` evidence consumed by the session only |
| T-LV-05 | Credential-presentation context produces separate evidence; initial evidence can never satisfy `HG-LIVE-PRES` |
| T-LV-06 | Response signature invalid → `UNKNOWN(RESPONSE_SIGNATURE_INVALID)` + integrity alert |
| T-LV-07 | Provider Contract v1 conformance suite ([05 §19.5](05-liveness-engine-integration.md#195-conformance-tests)), including no-1:N, statelessness, no decision vocabulary |
| T-LV-08 | `provider_class` gating: `STAND_IN` rejected by hard gates when `ENV=test`; `UNVALIDATED_MODEL` rejected when `ENV=prod` |
| T-LV-09 | No signals, similarity or liveness values appear in any tenant API response, notice, event or log |

### 42.9 Scoring and Policy (T-SC, T-PO)

| ID | Test |
|---|---|
| T-SC-01 | Determinism: identical input → identical result across runs and restarts |
| T-SC-02 | Input schema validation for each invalid class |
| T-SC-03 | Version metadata persisted (`model_version`, `feature_schema_version`, `input_hash`) |
| T-SC-04 | Bounds property `0 ≤ score ≤ 1000` |
| T-SC-05 | Engine not called on gate FAIL |
| T-SC-06 | Gate dominance property: any gate FAIL ⇒ `REJECTED` regardless of score |
| T-SC-07 | Historical stability after registering a new engine version |
| T-PO-01 | Decision rules table-driven fixtures (every row of [09 §28.4](09-scoring-and-policy-boundaries.md#284-decision-rules-v1)) |
| T-PO-02 | `INSUFFICIENT_EVIDENCE` mapping per reason |
| T-PO-03 | Reviewer cannot resolve `VERIFIED` with a failed gate |
| T-PO-04 | Policy file schema validation rejects unknown gates, non-finite values |

*Detailed algorithm tests are added when the scoring engine is designed.*

### 42.10 Authorization, Audit, Cache, API (T-AZ, T-AU, T-CA, T-API)

| ID | Test |
|---|---|
| T-AZ-01 | Authorization matrix exhaustive: every (principal kind × action) in [08 §24.3](08-consent-authorization-revocation.md#243-authorization-matrix) |
| T-AZ-02 | BOLA on every object route across tenants → 404 |
| T-AZ-03 | Holder scope escalation (capture before `SELECTED`, withdraw without `VERIFIED_HOLDER`) → denied |
| T-AZ-04 | Delivery retrieval by non-audience institution → 404, delivery unchanged |
| T-AZ-05 | Reviewer-only routes reject non-reviewer roles |
| T-AU-01 | Chain verification over E2E runs passes |
| T-AU-02 | Tamper detection: modify or delete a row (as owner with triggers disabled in test) → verification fails at that seq |
| T-AU-03 | Append-only triggers block UPDATE/DELETE/TRUNCATE for `ukyc_app` and owner |
| T-AU-04 | PII lint: event/audit/log schemas contain no denylisted property names |
| T-AU-05 | Tenant views: issuer chain lacks relier identity for transfer flows |
| T-AU-06 | Checkpoint acknowledgment with wrong `head_hash` → 422 + alert |
| T-AU-07 | Audit `payload_hmac` differs under different audit keys; plain SHA-256 of payload never stored |
| T-CA-01 | Poisoned status cache ignored |
| T-CA-02 | Valkey flush mid-transfer does not affect single-use artefacts |
| T-CA-03 | Valkey down → fail-closed on code redemption and captures |
| T-CA-04 | Idempotency replay after Valkey restart |
| T-API-01 | OpenAPI 3.1 validation of the spec; handlers validated against it; no `nullable` keyword |
| T-API-02 | Forbidden-endpoint grep ([12 §34.3](12-api-contract.md#343-forbidden-endpoints)) |
| T-API-03 | Error model conformance on all non-2xx responses |
| T-API-04 | Idempotency-Key reuse with different body → 422 |
| T-FX-01 | Stand-in fixture catalogue covers PASS/FAIL/UNKNOWN for each contract; stand-ins refuse to start when `ENV≠dev` |
| T-PR-01 | Captured logs from all E2E runs contain no PII patterns (names from fixtures, DOB formats, document numbers, base64 blobs > 256 bytes in log fields) |
| T-PR-02 | Schema introspection: no plaintext PII columns |
| T-PR-03 | Capture material destroyed after evaluation; reference destroyed on revoke/expiry |

### 42.11 Failure and Recovery (T-FR)

Rows F1–F12 of [13 §39](13-end-to-end-flows.md#39-failure-and-recovery) have dedicated integration tests.
Rows F13–F40 reference tests in the families above.

| ID | Failure row | Assertion |
|---|---|---|
| T-FR-01 | F1 OVD provider unavailable | Attempts up to cap, exhaustion evidence `UNKNOWN(PROVIDER_UNAVAILABLE)`, session `MANUAL_REVIEW` |
| T-FR-02 | F2 Invalid OVD source signature | `DECISION_MADE` → `REJECTED`, ScoreResult `NOT_SCORED`, later checks `CANCELLED` |
| T-FR-03 | F3 Initial liveness FAIL | `REJECTED`; no identity-match call |
| T-FR-04 | F4 Initial liveness low quality | Retries then `REJECTED(LOW_QUALITY)` per policy |
| T-FR-05 | F5 Duplicate block | `MANUAL_REVIEW`; block stays `PROVISIONAL` |
| T-FR-06 | F6 Scoring engine error | ScoreResult `ERRORED`; `MANUAL_REVIEW`; alert |
| T-FR-07 | F7 Manual review SLA | `EXPIRED`; block `DISCARDED` |
| T-FR-08 | F8 Signing agent unavailable | Job `SIGNATURE_PENDING` with retries; no credential row; `FAILED` after budget |
| T-FR-09 | F9 Signing agent refusal | Job `FAILED`; integrity alert |
| T-FR-10 | F10 Trust signer unavailable | Job `RECEIPT_PENDING` retries; `FAILED` with orphan signature digest |
| T-FR-11 | F11 Worker crash | Lease expiry → `TIMED_OUT` → new attempt |
| T-FR-12 | F12 Late provider result | Discarded; `LATE_RESULT_DISCARDED` audit |

### 42.12 End-to-End Suites (E2E)

| ID | Flow | Asserts |
|---|---|---|
| E2E-01 | Initial KYC → ACTIVE credential ([13 §36](13-end-to-end-flows.md#36-initial-kyc-sequence-diagram)) | States, evidence provenance, block version, credential verifies with verifier module only, audit chain valid |
| E2E-02 | Reuse at Bank B → reliance link ([13 §37](13-end-to-end-flows.md#37-credential-transfer-sequence-diagram), [§38](13-end-to-end-flows.md#38-graph-traversal-sequence)) | Assertions A–F below: materialisation, link, issuer blindness |
| E2E-03 | Key compromise ([Flow D](13-end-to-end-flows.md#flow-d-key-compromise)) | SUSPECT classification, re-issue, notices, historical VALID |
| E2E-04 | Holder mismatch ([Flow E](13-end-to-end-flows.md#flow-e-holder-mismatch)) | Terminal, no delivery, throttle |
| E2E-05 | False link ([Flow F](13-end-to-end-flows.md#flow-f-false-identity-link)) | Two of Flow F's three triggers (holder challenge, issuer revocation), the basis available to investigate, revoke with `FALSE_LINK_CONFIRMED`, reinstate when cleared, de-routing, the link's append-only history and the issuer's blindness. **Trigger 3 — invalidated evidence opening a review of the links whose basis consumed it — is not built: see R-23's neighbour R-24** |
| E2E-06 | CDD refresh with material change | Block version, credential revoked, notices |
| E2E-07 | Consent withdrawal after delivery | Link `RETENTION_ONLY`, notice, no new delivery |

#### 42.12.1 E2E-02 assertions A–F

This row read "all assertions A–F" from the start and the package never said what A–F were. They are
written out here, as built in Sprint 1.9, from §37 and §38 and the Gate 1B checklist. Each is a thing
the flow must *establish*, not a state it must pass through, and each is asserted by name in the
test.

| | Assertion | What it rules out |
|---|---|---|
| **A** | **Bank B verifies for itself.** The credential verifies from its signed bytes, a trust-registry snapshot and a published status list alone, through the isolated verifier, with no access to any issuer table — and the transfer's own `CREDENTIAL_AUTHENTICITY` and `CREDENTIAL_VALIDITY` findings say the same. | Bank B taking the platform's word for it, or reliance that silently depends on the issuer being online |
| **B** | **The consent is the text the holder was shown.** One `TRANSFER_DISCLOSURE` consent, its digest equal to the re-rendered page, granted only once the holder was verified, and consumed exactly once — by the authorization that released the claims. | An RP-asserted or RP-rendered consent; a consent reused for a second disclosure |
| **C** | **One capture, two findings.** `LIVENESS` and `HOLDER_MATCH` share a single `capture_id`, and both are recorded *after* the credential was validated (invariant I3). | The split-capture attack, and taking a person's biometrics to test a credential that was never going to be accepted |
| **D** | **Only what was asked for, re-checked, in Bank B's custody.** `delivered_claims` holds exactly the claims requested, consented and disclosable; the release passed the EP6 re-checks; the claims are sealed under Bank B's own key while the issuer's disclosures are untouched. | Over-disclosure, a delivery that outlives the grounds for it, and Bank B holding claims it cannot read without the platform |
| **E** | **Bank B makes its own decision, and the reliance is one record of its own.** The delivery feeds an `ONBOARDING_REUSE` session that reaches `VERIFIED` under Bank B's own policy, activating Bank B's block, with exactly one reliance link carrying exactly one basis naming that transfer. | Reliance conjured from a delivery without Bank B deciding anything; duplicate links; a link with no provenance |
| **F** | **Bank A learns nothing.** No record in the issuer's tenant — event, audit record, notice, link or consent — names the relier, its institution or its tenant; and the enumeration routes do not exist. | The issuer building a picture of who relies on it, which is the product's central promise |

Enumeration is asserted where it belongs rather than twice: the forbidden-endpoint check
(`internal/lintcheck`) proves no relationship, graph or neighbour route exists, and the BOLA suite
proves a cross-tenant read is a 404 identical to a missing object. F here is the data half — that
there is nothing in the issuer's tenant to enumerate in the first place.

### 42.13 Invariant Coverage

| Invariant ([01 §6.3](01-overview-scope-principles.md#63-invariants)) | Tests |
|---|---|
| I1 credential requires signature + receipt | T-SM-11, T-SIG-07 |
| I2 signed bytes immutable | T-AU-03 |
| I3 no biometrics before validation | T-TR-09 |
| I4 shared capture | T-TR-03, T-TR-13 |
| I5 consent grant requires holder verification | T-CN-02 |
| I6 release re-checks | T-TR-06, T-TR-16 |
| I7 no pre-verification disclosure to RP | T-TR-20 |
| I8 provider class gating | T-LV-08 |
| I9 event + audit atomic | T-SM-07 |
| I10 states match tables | T-SM-08 |
| I11 link only from reuse session | T-GR-06 |
| I12 reliance cap | T-GR-03 |
| I13 no cache authority | T-CA-01..04 |
| I14 UNKNOWN handling | T-PO-02, T-LV-02 |

## Finding-to-Test Traceability

Every CRITICAL and HIGH finding from [00](00-baseline-critique.md) maps to a redesign section, threats, and tests.

| Finding | Redesign | Threats ([14 §40](14-threat-and-privacy-model.md#40-threat-model)) | Tests |
|---|---|---|---|
| C1 Split capture | [04 §17](04-credential-and-presentation.md#17-transfer-time-liveness), [§18](04-credential-and-presentation.md#18-holder-matching) | TH-06, TH-07 | T-TR-03, T-TR-13, T-LV-07 |
| C2 Undefined reference / 1:N engine | [04 §18](04-credential-and-presentation.md#18-holder-matching), [05 §19.2](05-liveness-engine-integration.md#192-provider-contract-v1) | TH-06, TH-23, TH-34 | T-LV-07, T-TR-12, T-PR-03 |
| C3 Unenforceable bank signing | [06 §20.3](06-signatures-trust-registry-keys.md#203-institution-signing-agent), [§21.4](06-signatures-trust-registry-keys.md#214-registration-and-activation-procedure) | TH-14, TH-15 | T-SIG-13, T-SIG-14, T-SIG-15 |
| C4 Backdated signatures | [06 §21.2](06-signatures-trust-registry-keys.md#212-registry-structure), [Key Compromise Procedure](06-signatures-trust-registry-keys.md#key-compromise-procedure) | TH-13, TH-36 | T-SIG-06, T-SIG-07, E2E-03 |
| C5 Consent forgery | [08 §23](08-consent-authorization-revocation.md#23-consent) | TH-28, TH-29 | T-CN-01, T-CN-02 |
| C6 Transfer FSM order | [04 §15](04-credential-and-presentation.md#15-credential-transfer-architecture), [10 §30.14](10-state-machines.md#3014-credential-transfer-session) | TH-11, TH-35 | T-TR-06, T-TR-09, T-TR-20, T-SM-01, T-SM-02 |
| C7 Graph enumeration | [02 §8](02-identity-blocks-and-reliance-graph.md#8-identity-block-graph), [12 §34.3](12-api-contract.md#343-forbidden-endpoints) | TH-22, TH-24, TH-25 | T-GR-01, T-GR-04, T-GR-07, T-API-02 |
| C8 Engine decisions / untrained | [05](05-liveness-engine-integration.md), [09 §28](09-scoring-and-policy-boundaries.md#28-policy-boundary) | TH-04, TH-40 | T-LV-08, T-LV-09, T-SC-05 |
| H1 Dictionary-attackable hashes | [04 §14.3](04-credential-and-presentation.md#143-salted-commitments), [11 §32](11-events-audit-data-model-cache.md#32-audit-model) | TH-31 | T-EN-12, T-AU-07 |
| H2 Immutability contradiction | [04 §14.5](04-credential-and-presentation.md#145-immutability-and-re-issuance), [10 §30.12](10-state-machines.md#3012-issuance-job) | TH-32 | T-SM-11, T-AU-03 |
| H3 Global score | [04 §14.1](04-credential-and-presentation.md#141-two-records-one-credential) | TH-23 | T-TR-25 |
| H4 No status distribution | [08 §25.2](08-consent-authorization-revocation.md#252-credential-status-mechanism) | TH-10, TH-33 | T-TR-06, T-TR-11, T-CA-01 |
| H5 Consent FSM defects | [10 §30.15](10-state-machines.md#3015-consent) | TH-28 | T-CN-03, T-CN-04, T-CN-05, T-CN-06 |
| H6 FSM contradictions | [10 §30](10-state-machines.md#30-full-transition-tables) | — | T-SM-01 … T-SM-12 |
| H7 AES boundary | [07 §22](07-encryption.md#22-aes-encryption) | TH-17, TH-39 | T-EN-01 … T-EN-11 |
| H8 Phase-gate conflict | [16](16-phase-boundaries-and-roadmap.md), [ADR-001](adr/ADR-001-advanced-phase-1-core.md) | — | Gate checklist G-01 ([16 §44](16-phase-boundaries-and-roadmap.md#44-implementation-roadmap)) |
| H9 Engine gaps | [05 §19.3](05-liveness-engine-integration.md#193-required-engine-change-list) | TH-34, TH-41, TH-42 | T-LV-07 |
| H10 Weight licensing | [05 §19.6](05-liveness-engine-integration.md#196-licensing-and-model-provenance) | TH-45 | Gate checklist G-02 |
| H11 Phase 0 schemas | [12 §34.6](12-api-contract.md#346-phase-0-contract-corrections) | — | T-API-01, T-API-03 |
| H12 No actor model | [08 §24](08-consent-authorization-revocation.md#24-authorization) | TH-30 | T-AZ-01 … T-AZ-05 |
| H13 Stand-ins missing | [03 Stand-In Providers](03-verification-ovd-evidence.md#stand-in-providers) | — | T-FX-01 |
| H14 Cache authority | [11 §35](11-events-audit-data-model-cache.md#35-cache-valkey-and-redis-strategy) | TH-33 | T-CA-01 … T-CA-04 |
