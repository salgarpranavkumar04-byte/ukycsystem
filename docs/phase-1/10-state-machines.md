# uKYC Phase 1 — State Machines

> **Status:** Accepted 2026-09-16 — implementation baseline. **This file is the canonical source of state names** for the Phase 1 package; other
> files reference it. See [README](README.md). Related: [ADR-002](adr/ADR-002-separate-lifecycle-state-machines.md),
> [ADR-025](adr/ADR-025-static-fsm-tables-and-transactional-audit.md).

## 29. State-Machine Inventory

| § | State machine | Aggregate / table | Owner | Purpose | Baseline posture | Phase 1 posture | Build slice |
|---|---|---|---|---|---|---|---|
| [30.1](#301-institution) | Institution | `institutions` (registry projection) | Trust governance | Participating institution and capabilities | Implement | Implement | 1B (minimal row in 1A) |
| [30.2](#302-signing-key) | Signing Key | `signing_keys` (registry projection) | Institution + governance | Key lifecycle by log position | Implement registry lifecycle | Implement | 1B |
| [30.3](#303-trust-registry-entry) | Trust Registry Entry | `registry_proposals`, `trust_registry_entries` | Platform trust signer | Append-only co-signed log | *(absent)* | Implement | 1B |
| [30.4](#304-verification-session) | Verification Session | `verification_sessions` | Institution | Onboarding orchestration (full, reuse) | Implement | Implement (redesigned routing) | 1A (full), 1B (reuse) |
| [30.5](#305-verification-check) | Verification Check | `verification_checks` | Institution | One attempt | Implement | Implement | 1A |
| [30.6](#306-evidence) | Evidence | `evidence`, `evidence_status_events` | Producing provider / institution | Immutable result status | Implement (duplicate of Check) | Implement (split from Check) | 1A |
| [30.7](#307-ovd-record) | OVD Record | `ovd_records` | Verifying institution | Verified-document record | Implement | Implement (redesigned) | 1A |
| [30.8](#308-raw-document-material) | Raw Document Material | `raw_document_materials` | Verifying institution | Encrypted bytes, retention, purge | *(merged into OVD)* | Implement | 1A |
| [30.9](#309-identity-block) | Identity Block | `identity_blocks`, `identity_block_versions` | Owning institution | Versioned identity anchor | Implement | Implement (no UPDATED state) | 1A |
| [30.10](#3010-holder-biometric-reference) | Holder Biometric Reference | `holder_biometric_references` | Owning institution | Encrypted template for 1:1 match | *(absent)* | Implement | 1A (enroll), 1B (use) |
| [30.11](#3011-reliance-link) | Reliance Link | `reliance_links`, `reliance_link_basis`, `reliance_link_events` | Relying institution | Directional presentation-derived edge | Implement core lifecycle + graph | Implement (redesigned) | 1B |
| [30.12](#3012-issuance-job) | Issuance Job | `issuance_jobs` | Issuing institution | Assemble → sign → receipt | *(inside Credential)* | Implement | 1B |
| [30.13](#3013-credential) | Credential | `credentials`, `credential_status_events` | Issuing institution | Status of an immutable credential | Implement | Implement (status by events) | 1B |
| [30.14](#3014-credential-transfer-session) | Credential Transfer Session | `credential_transfer_sessions` | Platform (for RP and holder) | One presentation | Implement core | Implement (reordered) | 1B |
| [30.15](#3015-consent) | Consent | `consents` | Holder (recorded by platform / institution) | Scoped, single-use consent | Implement core contract | Implement | 1A (onboarding types), 1B (transfer) |
| [30.16](#3016-authorization) | Authorization | `authorizations` | Platform | Time-bounded disclosure permission | *(merged with consent)* | Implement | 1B |
| [30.17](#3017-delivery) | Delivery | `deliveries`, `delivered_claims` | Platform → relier | Materialisation | Core contract | Implement (pull) | 1B |
| [30.18](#3018-scoreresult) | ScoreResult | `score_results` | Scoring engine | Versioned output | Contract only | Contract + stub | 1A |
| [30.19](#3019-decision) | Decision | `decisions` | Policy engine | Outcome record | Implement | Implement | 1A |
| [30.20](#3020-audit-record-and-checkpoint) | Audit Record and Checkpoint | `audit_records`, `audit_checkpoints` | Tenant chain | Tamper-evident history | Implement | Implement | 1A |
| [18 §D](18-kyc-change-propagation.md#d-kyc-change-state-machine) | KYC Change | `kyc_changes` | Owning institution | A customer's change: validation, re-verification, new version, re-issuance | *(absent)* | Design (2026-09-18) | 1B (P1.14) |
| [18 §E](18-kyc-change-propagation.md#e-change-propagation-state-machine) | Change Propagation | `change_propagations`, `propagation_dependents` | Platform router | Impact analysis and delivery tracking for one credential status event | *(absent)* | Design (2026-09-18) | 1B (P1.14) |
| [18 §F](18-kyc-change-propagation.md#f-change-notification-state-machine-per-dependent) | Change Notification | `change_notifications`, `dependent_states` | Platform → relier | One dependent's notice, delivery and acknowledgement | *(absent)* | Design (2026-09-18) | 1B (P1.14) |
| [30.21](#3021-single-use-tokens) | Single-Use Tokens | `request_codes`, `share_codes`, `capture_challenges`, `registry_nonces` | Platform | Codes, challenges, nonces | *(absent)* | Implement | 1B |
| — | Liveness engine internal pipeline | Engine repo | Engine | ML service lifecycle | Outside core | **Outside core**; never exposed as decisions ([05](05-liveness-engine-integration.md)) | — |

## 30. Full Transition Tables

### 30.0 Kernel Rules and Legend

**Kernel rules** ([ADR-025](adr/ADR-025-static-fsm-tables-and-transactional-audit.md)):

1. **Static tables.** Each FSM is a Go table of `Transition{From []State, To State, Trigger, Actors, Guard, Effects, Event, Audit}`, compiled into the binary. Transitions are never configurable at runtime. A generated DB `CHECK` constraint restricts the state column to the table's states (invariant I10). Mermaid diagrams are generated from the same table in CI.
2. **Apply.** `fsm.Apply(ctx, tx, aggregateRef, command)`:
   1. loads the row and its `version`;
   2. finds the transition matching `(current state, command.trigger)`, else `ILLEGAL_TRANSITION`;
   3. checks the actor kind, else `FORBIDDEN`;
   4. runs the guard, else `PRECONDITION_FAILED` with reason code;
   5. runs effects;
   6. `UPDATE … SET state=$to, version=version+1 WHERE id=$id AND version=$v`; zero rows → `CONFLICT` (retryable);
   7. inserts `domain_events`, `audit_records`, `outbox`, all in the same transaction.
3. **Command idempotency.** Every command carries `command_id` (from the `Idempotency-Key`, the outbox message id, or the timer run id). `domain_events` has a unique `(aggregate_id, command_id)`. A replayed command returns the original outcome without re-applying.
4. **Cross-aggregate transitions** in one transaction lock rows in a fixed order: `(tenant_id, aggregate_type_rank, id)`. Audit chain heads are locked in ascending `tenant_id` order.
5. **Terminal states are immutable.** No transition leaves a terminal state. **Initial states are entered only by creation**, or by a loop on themselves: a transition that changes the row but not the state, such as a provisional block reserving its subject ([§30.9](#309-identity-block)). The one exception is an initial state the table declares *re-enterable*, one that is also a resting state: a credential is created ACTIVE and reinstated to ACTIVE ([§30.13](#3013-credential)). Kinds used below: `initial`, `intermediate`, `terminal`.
6. **Time** comes from PostgreSQL `now()` inside the transaction. Timers (sweepers) select due rows with `FOR UPDATE SKIP LOCKED` in batches.
7. **Provider calls, signing calls and other I/O never run inside a transaction.** Workers claim outbox rows, mark leases, call out, and apply the result in a new transaction.
8. **Structured errors:** `{code, message, retryable, request_id}` with codes `ILLEGAL_TRANSITION` (409), `PRECONDITION_FAILED` (422), `CONFLICT` (409, retryable), `FORBIDDEN` / `NOT_FOUND` (404 for non-owned).

**Column legend.**

| Column | Codes |
|---|---|
| From | `—` = creation. Comma-separated list = the transition applies from each listed state. |
| Actor | `INST` owning institution principal · `ISSUER` issuing institution principal · `RP` relying institution principal · `REVIEWER` institution reviewer role · `HOLDER` holder session · `GOV` governance admin · `SYS:<service>` platform service · `AGENT` institution signing agent · `TRUST` trust signer |
| DB effect | `STD` = conditional update of state + version, plus domain event, audit record and outbox row in one transaction. `+` lists extra effects in the same transaction. |
| Retry | `CLIENT` caller may retry with the same key · `WORKER(n)` outbox worker, n attempts, exponential backoff · `TIMER` sweeper re-runs · `NONE` |
| Idempotency | `IK` Idempotency-Key (PostgreSQL, scoped tenant+principal+route, request hash) · `CMD` command-id dedupe · `VER` optimistic version · `NAT(x)` natural unique key x |
| Failure handling | Behaviour when the guard fails or effects cannot complete; transaction always rolls back on error |

---

### 30.1 Institution

| State | Kind | Meaning |
|---|---|---|
| `REGISTERED` | initial | Legal entity and admin key submitted |
| `PENDING_VERIFICATION` | intermediate | Governance due diligence in progress |
| `ACTIVE` | intermediate | May act per capabilities (`can_issue`, `can_rely`) |
| `SUSPENDED` | intermediate | Temporarily barred from issuing and relying |
| `REJECTED` | terminal | Registration refused |
| `REVOKED` | terminal | Permanently removed from trust |

```mermaid
stateDiagram-v2
  [*] --> REGISTERED
  REGISTERED --> PENDING_VERIFICATION
  PENDING_VERIFICATION --> ACTIVE
  PENDING_VERIFICATION --> REJECTED
  ACTIVE --> SUSPENDED
  SUSPENDED --> ACTIVE
  ACTIVE --> REVOKED
  SUSPENDED --> REVOKED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | REGISTERED | Register institution | GOV | Legal-entity reference unique; admin public key present | `STD` + registry proposal `INSTITUTION_REGISTERED` | InstitutionRegistered | INSTITUTION_REGISTERED | CLIENT | IK, NAT(legal_entity_ref) | Duplicate → 409 |
| REGISTERED | PENDING_VERIFICATION | Admin key proof of possession received | GOV | PoP signature valid over registry nonce | `STD` + nonce REDEEMED | InstitutionVerificationStarted | INSTITUTION_VERIFICATION_STARTED | CLIENT | IK, VER | Invalid PoP → 422, state unchanged |
| PENDING_VERIFICATION | ACTIVE | Approve | GOV | Due-diligence checklist complete; capabilities chosen | `STD` + registry entry `INSTITUTION_STATUS_CHANGED` + `INSTITUTION_CAPABILITY_CHANGED` appended | InstitutionActivated | INSTITUTION_ACTIVATED | CLIENT | IK, VER | Trust signer unavailable → 503 retryable, rollback |
| PENDING_VERIFICATION | REJECTED | Reject | GOV | Reason code | `STD` + registry entry | InstitutionRejected | INSTITUTION_REJECTED | CLIENT | IK, VER | — |
| ACTIVE | SUSPENDED | Suspend | GOV (or institution request co-signed by `institution_admin`) | Reason code | `STD` + registry entry; issuance jobs `REQUESTED`/`PAYLOAD_ASSEMBLED` → CANCELLED; open transfers as RP or issuer fail at next guard | InstitutionSuspended | INSTITUTION_SUSPENDED | CLIENT | IK, VER | — |
| SUSPENDED | ACTIVE | Reinstate | GOV | Suspension reason cleared | `STD` + registry entry | InstitutionReinstated | INSTITUTION_REINSTATED | CLIENT | IK, VER | — |
| ACTIVE, SUSPENDED | REVOKED | Revoke | GOV | Reason code | `STD` + registry entry + every key `KEY_REVOKED(INSTITUTION_REVOKED)` | InstitutionRevoked | INSTITUTION_REVOKED | CLIENT | IK, VER | — |

**Phase 1B implementation notes (§30.1)** (`internal/domain/trust/institutions.go`).

- **Every state change is a registry entry.** That includes the proof of possession (`INSTITUTION_STATUS_CHANGED`,
  `REGISTERED → PENDING_VERIFICATION`, reason `ADMIN_KEY_PROVEN`).
- **The table is a projection.** `ProjectInstitutions` rebuilds the institutions table from the log.
- **Scope.** Governance acts only on institutions its registry recorded.
- **Nothing waits.** Registry actions arrive with their signatures and are appended in one unit, or refused:
  there is no persisted `PROPOSED` state (§30.3).
- **Self-suspension** (batch 8). `ACTIVE → SUSPENDED` by the institution itself.
  - Its `INSTITUTION_STATUS_CHANGED` carries `initiated_by: INSTITUTION`, the admin key's co-signature over
    `{registry_id, institution_id, reason_code, after_log_seq}`, and that position.
  - A request naming a position the institution has moved past is refused (`REQUEST_STALE`), so it
    cannot be replayed after a reinstatement.
  - Only governance reinstates.
- **Rejection cascades** (batch 8). Keys registered while the institution was being verified are rejected
  with it (`INSTITUTION_REJECTED`).
- **Duplicates** (batch 8). A duplicate legal entity or key is `422 PRECONDITION_FAILED` with its reason,
  not 409: §34.5's 409 codes are a retryable version conflict and `ALREADY_CONSUMED`.

### 30.2 Signing Key

| State | Kind | Meaning |
|---|---|---|
| `REGISTERED` | initial | Key submitted with PoP + institution co-signature; awaiting approval |
| `ACTIVE` | intermediate | Current key for its purpose; signs new artefacts |
| `RETIRING` | intermediate | Successor active; no new signatures after `retiring_log_seq`; verifies |
| `RETIRED` | intermediate | Verification only |
| `REJECTED` | terminal | Registration refused |
| `REVOKED` | terminal | Revoked with `revocation_reason` (and `compromised_since_log_seq` if COMPROMISED) |

```mermaid
stateDiagram-v2
  [*] --> REGISTERED
  REGISTERED --> ACTIVE
  REGISTERED --> REJECTED
  ACTIVE --> RETIRING
  RETIRING --> RETIRED
  ACTIVE --> REVOKED
  RETIRING --> REVOKED
  RETIRED --> REVOKED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | REGISTERED | Submit key registration | INST (via AGENT-produced signatures) | Institution `ACTIVE` or `PENDING_VERIFICATION`; PoP valid; `institution_admin` co-signature valid; continuity signature valid when a same-purpose key is `ACTIVE`; purpose and environment allowed; registry nonce unused | `STD` + nonce REDEEMED + registry entry `KEY_REGISTERED` | SigningKeyRegistered | KEY_REGISTERED | CLIENT | IK, NAT(key_id) | Any signature invalid → 422, nothing appended |
| REGISTERED | ACTIVE | Approve activation | GOV | Institution `ACTIVE`; emergency path: rotation delay satisfied (modelled; enforced Phase 2) | `STD` + registry entry `KEY_ACTIVATED`; same-purpose predecessor `ACTIVE → RETIRING` in same tx | SigningKeyActivated | KEY_ACTIVATED | CLIENT | IK, VER | Trust signer unavailable → 503 retryable |
| REGISTERED | REJECTED | Reject | GOV | Reason code | `STD` + registry entry | SigningKeyRejected | KEY_REJECTED | CLIENT | IK, VER | — |
| ACTIVE | RETIRING | Successor activated | SYS:trust | Successor of same purpose `ACTIVE` in same tx | `STD` + registry entry `KEY_RETIRING` | SigningKeyRetiring | KEY_RETIRING | NONE | CMD | Fails with successor activation (same tx) |
| RETIRING | RETIRED | Grace window elapsed | SYS:sweeper | `now() ≥ retiring_at + grace` (default 24 h); in-flight issuance jobs on this key finished or re-signed | `STD` + registry entry `KEY_RETIRED` | SigningKeyRetired | KEY_RETIRED | TIMER | CMD | Jobs still pending → skip, next run |
| ACTIVE, RETIRING, RETIRED | REVOKED | Revoke / declare compromise | INST (`institution_admin` co-sign) or GOV (emergency) | Reason code; if `COMPROMISED`: `compromised_since_log_seq ≤ head` | `STD` + registry entries `KEY_REVOKED` (+ `KEY_COMPROMISE_DECLARED`); issuance jobs using key → FAILED; agents reload | SigningKeyRevoked | KEY_REVOKED | CLIENT | IK, VER | Trust signer unavailable → 503; the agent disables the key locally immediately regardless (fail closed) |

**Implementation notes (Sprint 1.4 batch 5a)** (`internal/domain/signingkey`, `internal/domain/trust/keys.go`).

- **Actors as built.**
  - `register`: the institution.
  - `activate` and `reject`: governance.
  - `begin_retiring` and `retire`: the trust service. `begin_retiring` happens only inside a successor's
    activation.
  - `revoke`: the institution (co-signed) or governance.
- **Institution revocation.** ACTIVE, RETIRING and RETIRED keys go to REVOKED (`INSTITUTION_REVOKED`).
  There is no `REGISTERED → REVOKED`, so REGISTERED keys go to REJECTED.
- **Invariant.** A partial unique index (`signing_keys_one_active`) allows one ACTIVE key per institution
  and purpose.
- **Compromise position.** `compromised_since_log_seq` must lie between the key's `registered_log_seq`
  and the registry head.
- **Not yet enforced.** The in-flight issuance guard on `retire` and the "issuance jobs → FAILED" effect
  of `revoke` wait for P1.7.
- **Admin keys** (batch 8). An `institution_admin` key goes through the same machine to replace the
  current admin key (§26.2). The current admin key cannot be revoked (`KEY_IS_CURRENT_ADMIN`).
- **The emergency path** (batch 8) is recorded on the key at registration (`emergency_path`). `activate`
  waits `EmergencyRotationDelay` positions: zero in Phase 1, set in Phase 2.

### 30.3 Trust Registry Entry

| State | Kind | Meaning |
|---|---|---|
| `PROPOSED` | initial | Entry body prepared; collecting required co-signatures |
| `APPENDED` | intermediate | In the log with `log_seq`, `entry_hash`, registry signature |
| `CHECKPOINTED` | terminal | Covered by a signed checkpoint |
| `ABANDONED` | terminal | Proposal invalid or expired |

```mermaid
stateDiagram-v2
  [*] --> PROPOSED
  [*] --> APPENDED: receipts and status-list publications
  PROPOSED --> APPENDED
  PROPOSED --> ABANDONED
  APPENDED --> CHECKPOINTED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | PROPOSED | Registry action requested (institution, key, root certification, document issuer) | SYS:trust | Body validates against entry-type schema | Insert `registry_proposals` | RegistryEntryProposed | REGISTRY_ENTRY_PROPOSED | NONE | NAT(proposal_id) | Schema invalid → 422 |
| — | APPENDED | Issuance receipt (`CREDENTIAL_LOGGED`) or `STATUS_LIST_PUBLISHED` | TRUST | Issuer signature over credential or status list verifies against an `ACTIVE` key of the right purpose | Under registry advisory lock: `log_seq = head + 1`, compute `entry_hash`, insert entry, sign | RegistryEntryAppended | REGISTRY_ENTRY_APPENDED | WORKER(5) | NAT(credential_digest) / NAT(list_id, list_version) | Signature invalid → refuse (issuance job FAILED); lock timeout → retry |
| PROPOSED | APPENDED | Required signatures complete | TRUST | All co-signatures for entry type valid; referenced institution/key states allow the change | Under lock: assign `log_seq`, insert immutable entry, update projections (`institutions`, `signing_keys`) | RegistryEntryAppended | REGISTRY_ENTRY_APPENDED | WORKER(5) | NAT(proposal_id) | Signer unavailable → stays PROPOSED, retry |
| PROPOSED | ABANDONED | Invalid co-signature, or proposal older than 24 h, or GOV withdraws | SYS:trust / GOV | — | Update proposal | RegistryEntryAbandoned | REGISTRY_ENTRY_ABANDONED | NONE | CMD | — |
| APPENDED | CHECKPOINTED | Checkpoint issued covering the entry | TRUST | Every 100 entries or 60 s | Insert `trust_registry_checkpoints` signed by `registry_ops`; mark entries ≤ `tree_size` | RegistryCheckpointed | REGISTRY_CHECKPOINT_ISSUED | TIMER | NAT(checkpoint_seq) | Signer unavailable → next run; `max_snapshot_age` makes verifiers return UNKNOWN meanwhile |

### 30.4 Verification Session

Two session types share one FSM table; each transition names its type.

| State | Kind | Meaning |
|---|---|---|
| `CREATED` | initial | Session created with frozen check plan |
| `DOCUMENT_PENDING` | intermediate | FULL: document checks outstanding |
| `DOCUMENT_VERIFIED` | intermediate | FULL: document stage complete with **no hard-gate FAIL** (may include UNKNOWN) |
| `LIVENESS_PENDING` | intermediate | FULL: liveness check outstanding |
| `LIVENESS_VERIFIED` | intermediate | FULL: liveness stage complete, no FAIL |
| `IDENTITY_PENDING` | intermediate | FULL: identity checks outstanding |
| `IDENTITY_VERIFIED` | intermediate | FULL: identity stage complete, no FAIL |
| `REUSE_EVIDENCE_PENDING` | intermediate | REUSE: intake and own checks outstanding |
| `REUSE_EVIDENCE_VERIFIED` | intermediate | REUSE: stage complete, no FAIL |
| `SCORING` | intermediate | Gates passed; scoring and policy running (same transaction as decision) |
| `DECISION_MADE` | intermediate | Decision recorded; post-decision effects pending |
| `MANUAL_REVIEW` | intermediate | Awaiting reviewer resolution (not terminal) |
| `VERIFIED` | terminal | Verified; post-decision effects committed |
| `REJECTED` | terminal | Rejected |
| `EXPIRED` | terminal | Session or review TTL elapsed |
| `CANCELLED` | terminal | Cancelled by institution |

```mermaid
stateDiagram-v2
  [*] --> CREATED
  CREATED --> DOCUMENT_PENDING: FULL
  DOCUMENT_PENDING --> DOCUMENT_VERIFIED
  DOCUMENT_VERIFIED --> LIVENESS_PENDING
  LIVENESS_PENDING --> LIVENESS_VERIFIED
  LIVENESS_VERIFIED --> IDENTITY_PENDING
  IDENTITY_PENDING --> IDENTITY_VERIFIED
  IDENTITY_VERIFIED --> SCORING
  CREATED --> REUSE_EVIDENCE_PENDING: REUSE
  REUSE_EVIDENCE_PENDING --> REUSE_EVIDENCE_VERIFIED
  REUSE_EVIDENCE_VERIFIED --> SCORING
  DOCUMENT_PENDING --> DECISION_MADE: hard-gate FAIL
  LIVENESS_PENDING --> DECISION_MADE: hard-gate FAIL
  IDENTITY_PENDING --> DECISION_MADE: hard-gate FAIL
  REUSE_EVIDENCE_PENDING --> DECISION_MADE: hard-gate FAIL
  SCORING --> DECISION_MADE
  DECISION_MADE --> VERIFIED
  DECISION_MADE --> REJECTED
  DECISION_MADE --> MANUAL_REVIEW
  MANUAL_REVIEW --> VERIFIED
  MANUAL_REVIEW --> REJECTED
  MANUAL_REVIEW --> SCORING: new evidence
  MANUAL_REVIEW --> EXPIRED
```

(Every pre-`SCORING` state can also go to `EXPIRED` and `CANCELLED`; see the table.)

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | CREATED | Create session | INST | Institution `ACTIVE`; FULL/INITIAL: none; FULL/CDD_REFRESH: block owned and `ACTIVE` or `SUSPENDED`; REUSE: transfer `DELIVERED`, audience = institution, not consumed by another session; `can_rely` | `STD` + freeze `check_plan_version`; FULL/INITIAL: identity block → PROVISIONAL; REUSE/CLAIMS: identity block → PROVISIONAL | VerificationSessionCreated | VERIFICATION_SESSION_CREATED | CLIENT | IK | 422 with reason |
| CREATED | DOCUMENT_PENDING | Start document stage (FULL) | SYS:orchestrator | Plan has document checks | `STD` + insert document checks REQUESTED + outbox | VerificationStageStarted | VERIFICATION_STAGE_STARTED | NONE | CMD | Same tx as creation follow-up; failure rolls back to CREATED and is retried by outbox |
| CREATED | REUSE_EVIDENCE_PENDING | Start reuse stage (REUSE) | SYS:orchestrator | Plan has `CREDENTIAL_REUSE_INTAKE` | `STD` + insert checks REQUESTED + outbox | VerificationStageStarted | VERIFICATION_STAGE_STARTED | NONE | CMD | As above |
| DOCUMENT_PENDING | DOCUMENT_VERIFIED | Last required document check terminal | SYS:orchestrator | All required document checks have evidence or exhaustion; no gate FAIL | `STD` | VerificationStageCompleted | VERIFICATION_STAGE_COMPLETED | NONE | CMD | Evidence FAIL arrives concurrently → CONFLICT; re-evaluated |
| DOCUMENT_VERIFIED | LIVENESS_PENDING | Start liveness stage | SYS:orchestrator | Plan has liveness | `STD` + insert liveness check REQUESTED + capture challenge ISSUED | VerificationStageStarted | VERIFICATION_STAGE_STARTED | NONE | CMD | — |
| LIVENESS_PENDING | LIVENESS_VERIFIED | Liveness check terminal | SYS:orchestrator | Evidence recorded or exhausted; no gate FAIL | `STD` | VerificationStageCompleted | VERIFICATION_STAGE_COMPLETED | NONE | CMD | — |
| LIVENESS_VERIFIED | IDENTITY_PENDING | Start identity stage | SYS:orchestrator | — | `STD` + insert identity checks (match, biometric auth, duplicate, sanctions) REQUESTED; template extraction if enrollment consent GRANTED | VerificationStageStarted | VERIFICATION_STAGE_STARTED | NONE | CMD | — |
| IDENTITY_PENDING | IDENTITY_VERIFIED | Last identity check terminal | SYS:orchestrator | No gate FAIL | `STD` | VerificationStageCompleted | VERIFICATION_STAGE_COMPLETED | NONE | CMD | — |
| REUSE_EVIDENCE_PENDING | REUSE_EVIDENCE_VERIFIED | Last reuse-stage check terminal | SYS:orchestrator | No gate FAIL | `STD` | VerificationStageCompleted | VERIFICATION_STAGE_COMPLETED | NONE | CMD | — |
| DOCUMENT_PENDING, LIVENESS_PENDING, IDENTITY_PENDING, REUSE_EVIDENCE_PENDING | DECISION_MADE | Hard-gate evidence FAIL | SYS:orchestrator | Evidence `FAIL` for a gate in the catalogue | `STD` + outstanding checks → CANCELLED + ScoreResult NOT_SCORED + Decision FINAL(`REJECTED`) | VerificationHardGateFailed, DecisionRecorded | VERIFICATION_HARD_GATE_FAILED | NONE | CMD | — |
| IDENTITY_VERIFIED, REUSE_EVIDENCE_VERIFIED | SCORING | Gates evaluated | SYS:orchestrator | `EvaluateGates` has no FAIL | `STD` + insert features | VerificationScoringStarted | VERIFICATION_SCORING_STARTED | NONE | CMD | — |
| SCORING | DECISION_MADE | Score and decide | SYS:orchestrator | ScoringEngine returned (GENERATED or ERRORED) | `STD` + ScoreResult + Decision FINAL | ScoreGenerated, DecisionRecorded | DECISION_RECORDED | NONE | CMD | Engine panic → ScoreResult ERRORED → policy → MANUAL_REVIEW |
| DECISION_MADE | VERIFIED | Apply VERIFIED effects | SYS:orchestrator | Decision outcome `VERIFIED` | `STD` + effects per [03 §11.5](03-verification-ovd-evidence.md#115-post-decision-effects): block ACTIVE / version appended; reference ACTIVE; issuance job REQUESTED; reuse link created; raw material RETAINED; evidence CONSUMED | VerificationSessionVerified | VERIFICATION_SESSION_VERIFIED | WORKER(10) | CMD | Effect failure → rollback; stays DECISION_MADE; retried |
| DECISION_MADE | REJECTED | Apply REJECTED effects | SYS:orchestrator | Outcome `REJECTED` | `STD` + block DISCARDED; reference DESTROYED; raw material per retention policy | VerificationSessionRejected | VERIFICATION_SESSION_REJECTED | WORKER(10) | CMD | As above |
| DECISION_MADE | MANUAL_REVIEW | Route to review | SYS:orchestrator | Outcome `MANUAL_REVIEW` | `STD` + `review_due_at` | VerificationManualReviewOpened | MANUAL_REVIEW_OPENED | NONE | CMD | — |
| MANUAL_REVIEW | SCORING | Reviewer attaches new evidence and requests re-score | REVIEWER | New evidence recorded after last ScoreResult | `STD` + prior ScoreResult → SUPERSEDED | VerificationRescoreRequested | MANUAL_REVIEW_RESCORE | CLIENT | IK | — |
| MANUAL_REVIEW | VERIFIED | Reviewer resolves VERIFIED | REVIEWER | No gate FAIL; reviewer ≠ session creator when four-eyes policy set | `STD` + Decision FINAL(`MANUAL_REVIEW_RESOLUTION`, VERIFIED), prior decision SUPERSEDED + VERIFIED effects | VerificationSessionVerified | MANUAL_REVIEW_RESOLVED | CLIENT | IK, VER | Gate FAIL → 422 `GATE_FAILED_CANNOT_VERIFY` |
| MANUAL_REVIEW | REJECTED | Reviewer resolves REJECTED | REVIEWER | Reason codes | `STD` + Decision FINAL, prior SUPERSEDED + REJECTED effects | VerificationSessionRejected | MANUAL_REVIEW_RESOLVED | CLIENT | IK, VER | — |
| MANUAL_REVIEW | EXPIRED | Review SLA elapsed | SYS:sweeper | `now() > review_due_at` | `STD` + REJECTED-style effects | VerificationSessionExpired | VERIFICATION_SESSION_EXPIRED | TIMER | CMD | — |
| CREATED, DOCUMENT_PENDING, DOCUMENT_VERIFIED, LIVENESS_PENDING, LIVENESS_VERIFIED, IDENTITY_PENDING, IDENTITY_VERIFIED, REUSE_EVIDENCE_PENDING, REUSE_EVIDENCE_VERIFIED | EXPIRED | Session TTL elapsed (default 24 h) | SYS:sweeper | `now() > expires_at` | `STD` + checks CANCELLED; block DISCARDED; reference DESTROYED | VerificationSessionExpired | VERIFICATION_SESSION_EXPIRED | TIMER | CMD | — |
| CREATED, DOCUMENT_PENDING, DOCUMENT_VERIFIED, LIVENESS_PENDING, LIVENESS_VERIFIED, IDENTITY_PENDING, IDENTITY_VERIFIED, REUSE_EVIDENCE_PENDING, REUSE_EVIDENCE_VERIFIED | CANCELLED | Cancel | INST | — | `STD` + as EXPIRED | VerificationSessionCancelled | VERIFICATION_SESSION_CANCELLED | CLIENT | IK, VER | — |

**Phase 1A implementation notes (§30.4)** (`internal/domain/onboarding`).

- **Atomic moves.** Moves the table makes atomic are one unit:
  - a hard-gate failure: session transition, outstanding checks CANCELLED, ScoreResult NOT_SCORED,
    Decision REJECTED
  - scoring: session transition, ScoreResult, Decision, and on a re-score the superseding of both
  - VERIFIED: session transition together with evidence CONSUMED
- **Everything else is an idempotent step.** Work owned by other aggregates' services runs as steps
  with deterministic command ids, and the session transition comes last. That work is scheduling checks,
  moving OVD records, activating or discarding the block, and retaining raw material. A crash leaves the
  session in its state, and the next `Advance` replays finished steps and continues.
- **Who calls `Advance`.** The gateway's outbox consumer does, the moment a check ends, and the
  `session-driver` job does it again for every session in a state that can move without new input. The
  job is the safety net for a message lost or a crash mid-way; neither path is required for the other to
  work. `TIMER` rows are the `session-expiry` job (`internal/service`).
- **Capture subject.** The capture is submitted by the institution (`SubmitCapture`) and names the
  liveness subject. Identity match, biometric authentication and screening run on the same subject;
  the duplicate check runs on the session.
- **Review.**
  - A reviewer asks for new evidence as the next attempt at an existing check, inside its attempt cap.
    A new capture would leave the old capture's evidence live, and `HG-CAPTURE` would then fail on two
    captures.
  - Re-scoring clears `review_due_at`.
  - A resolution is recorded first, then its effects run and the session moves under the reviewer's
    identity. `Advance` finishes a resolution interrupted between the two.
- **Frozen policy.** A session is judged under the policy version it froze at creation, and two
  different files claiming one version are refused.
- **Duplicate found only at activation.** The failure-handling note on PROVISIONAL → ACTIVE says a
  unique `lookup_index` conflict sends the session to MANUAL_REVIEW. From a VERIFIED decision that is not
  a legal move: only a MANUAL_REVIEW decision can be superseded. The session therefore stays in
  DECISION_MADE with `DUPLICATE_BLOCK_FOUND` for an operator. The DUPLICATE_CHECK evidence before the
  decision is what normally routes a duplicate to review.
- **Not built in 1A.**
  - Holder biometric reference enrollment during the identity stage ("template extraction") is not
    orchestrated. The extraction contract belongs to the liveness engine integration (Phase 1B), which
    needs the product owner's current engine path first. `biometricref.References.Enroll` exists and is
    tested.
  - `ONBOARDING_REUSE` is Phase 1B.

### 30.5 Verification Check

| State | Kind | Meaning |
|---|---|---|
| `REQUESTED` | initial | Attempt scheduled (outbox) |
| `IN_PROGRESS` | intermediate | Claimed by a worker (lease) or awaiting reviewer |
| `COMPLETED` | terminal | Produced exactly one Evidence |
| `ERRORED` | terminal | Transport / provider error; no Evidence |
| `TIMED_OUT` | terminal | Provider timeout or lease expiry; no Evidence |
| `CANCELLED` | terminal | Session ended or gate failed |

```mermaid
stateDiagram-v2
  [*] --> REQUESTED
  REQUESTED --> IN_PROGRESS
  IN_PROGRESS --> COMPLETED
  IN_PROGRESS --> ERRORED
  IN_PROGRESS --> TIMED_OUT
  REQUESTED --> CANCELLED
  IN_PROGRESS --> CANCELLED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | REQUESTED | Schedule attempt | SYS:orchestrator | Session in matching stage; `attempt_no ≤ cap`; previous attempt terminal | Insert check (`attempt_no`, `supersedes_check_id`) + outbox | VerificationCheckRequested | CHECK_REQUESTED | NONE | NAT(session_id, check_type, subject_ref, attempt_no) | Cap exceeded → no insert; orchestrator records exhaustion evidence |
| REQUESTED | IN_PROGRESS | Worker claims / reviewer opens | SYS:worker / REVIEWER | Session non-terminal; for OSV: reviewer role | `STD` + `lease_until` | VerificationCheckStarted | CHECK_STARTED | WORKER(1) | VER | Session terminal → CANCELLED instead |
| IN_PROGRESS | COMPLETED | Provider response accepted / reviewer submits | SYS:worker / REVIEWER | Response schema valid; signature verified or status recorded; challenge echo valid; lease held | `STD` + insert Evidence (ACTIVE) + outbox to orchestrator | VerificationCheckCompleted, EvidenceRecorded | CHECK_COMPLETED | NONE | NAT(check_id) on evidence | Validation failure → Evidence UNKNOWN(`RESPONSE_INVALID`) still recorded |
| IN_PROGRESS | ERRORED | Transport error, 4xx, 5xx | SYS:worker | — | `STD` + if `attempt_no < cap`: new check REQUESTED with backoff; else core Evidence UNKNOWN(`PROVIDER_UNAVAILABLE`) | VerificationCheckErrored | CHECK_ERRORED | WORKER via new attempt | CMD | 4xx auth/config → no further attempts; alert |
| IN_PROGRESS | TIMED_OUT | Provider timeout, or lease expired without result | SYS:worker / SYS:sweeper | `now() > lease_until` | As ERRORED | VerificationCheckTimedOut | CHECK_TIMED_OUT | WORKER via new attempt | CMD | Late provider result for a timed-out check → discarded, audited `LATE_RESULT_DISCARDED` |
| REQUESTED, IN_PROGRESS | CANCELLED | Session terminal or hard-gate short-circuit | SYS:orchestrator | — | `STD` | VerificationCheckCancelled | CHECK_CANCELLED | NONE | CMD | Late result → discarded, audited |

### 30.6 Evidence

| State | Kind | Meaning |
|---|---|---|
| `ACTIVE` | initial | Result usable within `valid_until` |
| `CONSUMED` | intermediate | Used by a decision or authorization (single use); may still be invalidated |
| `SUPERSEDED` | terminal | Replaced by a newer attempt's evidence before use |
| `EXPIRED` | terminal | Past `valid_until` before use |
| `INVALIDATED` | terminal | Later found untrustworthy (provider compromise, model recall) |

```mermaid
stateDiagram-v2
  [*] --> ACTIVE
  ACTIVE --> CONSUMED
  ACTIVE --> SUPERSEDED
  ACTIVE --> EXPIRED
  ACTIVE --> INVALIDATED
  CONSUMED --> INVALIDATED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | ACTIVE | Check COMPLETED, exhaustion, verifier or reuse intake result | SYS:worker / SYS:orchestrator / SYS:transfer | Result, provenance, `provider_class` present | Insert immutable evidence + status event | EvidenceRecorded | EVIDENCE_RECORDED | NONE | NAT(check_id) or NAT(session_id, check_type, `EXHAUSTED`) | Missing provenance → reject insert (bug) |
| ACTIVE | CONSUMED | Used by decision / authorization | SYS:orchestrator / SYS:transfer | `consumed_by` null; within `valid_until` | Insert status event; set `consumed_by` | EvidenceConsumed | EVIDENCE_CONSUMED | NONE | NAT(evidence_id) single consumption | Already consumed → 409 + integrity alert |
| ACTIVE | SUPERSEDED | Newer attempt's evidence recorded | SYS:orchestrator | Same session, check type, subject; not consumed | Insert status event | EvidenceSuperseded | EVIDENCE_SUPERSEDED | NONE | CMD | — |
| ACTIVE | EXPIRED | Freshness elapsed | SYS:sweeper | `now() > valid_until` | Insert status event | EvidenceExpired | EVIDENCE_EXPIRED | TIMER | CMD | Also evaluated lazily at use (`HG-FRESH`) |
| ACTIVE, CONSUMED | INVALIDATED | Provider/model found untrustworthy | GOV / INST (trust operations) | Incident reference | Insert status event; open review tasks for sessions and credentials that consumed it (no automatic decision reversal) | EvidenceInvalidated | EVIDENCE_INVALIDATED | CLIENT | IK | — |

### 30.7 OVD Record

| State | Kind | Meaning |
|---|---|---|
| `RECEIVED` | initial | Document fetched or uploaded; raw material staged |
| `VERIFYING` | intermediate | Document checks in progress |
| `VERIFIED` | intermediate | All document gates PASS |
| `INCONCLUSIVE` | intermediate | Required document evidence UNKNOWN after caps |
| `REJECTED` | terminal | A document gate FAILed |
| `DISCARDED` | terminal | Session ended while inconclusive |
| `EXPIRED` | terminal | Document expiry reached |
| `SOURCE_REVOKED` | terminal | Issuing source reports revocation |
| `SUPERSEDED` | terminal | Newer verified OVD of same type for the block |

```mermaid
stateDiagram-v2
  [*] --> RECEIVED
  RECEIVED --> VERIFYING
  VERIFYING --> VERIFIED
  VERIFYING --> REJECTED
  VERIFYING --> INCONCLUSIVE
  INCONCLUSIVE --> VERIFYING
  INCONCLUSIVE --> DISCARDED
  VERIFIED --> EXPIRED
  VERIFIED --> SOURCE_REVOKED
  VERIFIED --> SUPERSEDED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | RECEIVED | Source fetch complete / upload complete | SYS:ovd / INST | Session `DOCUMENT_PENDING`; for pulls: consent `SOURCE_DOCUMENT_FETCH` GRANTED; raw material `STAGED_ENCRYPTED` | Insert OVD record + claims envelope (C2) | OvdReceived | OVD_RECEIVED | CLIENT | IK, NAT(session_id, source_ref) | Stream failure → no record; blob and DEK cleaned up |
| RECEIVED | VERIFYING | Document checks scheduled | SYS:orchestrator | — | `STD` | OvdVerificationStarted | OVD_VERIFICATION_STARTED | NONE | CMD | — |
| VERIFYING | VERIFIED | All document evidence PASS | SYS:orchestrator | Signature, integrity, expiry PASS | `STD` + `verified_at` | OvdVerified | OVD_VERIFIED | NONE | CMD | — |
| VERIFYING | REJECTED | Any document gate FAIL | SYS:orchestrator | Evidence FAIL | `STD` | OvdRejected | OVD_REJECTED | NONE | CMD | — |
| VERIFYING | INCONCLUSIVE | Required evidence UNKNOWN after caps | SYS:orchestrator | — | `STD` | OvdInconclusive | OVD_INCONCLUSIVE | NONE | CMD | — |
| INCONCLUSIVE | VERIFYING | Re-verification requested | INST / REVIEWER | Session non-terminal; policy allows extra attempt | `STD` + new check REQUESTED | OvdVerificationStarted | OVD_REVERIFY_REQUESTED | CLIENT | IK | — |
| INCONCLUSIVE | DISCARDED | Session terminal | SYS:orchestrator | — | `STD` | OvdDiscarded | OVD_DISCARDED | NONE | CMD | — |
| VERIFIED | EXPIRED | Document expiry | SYS:sweeper | `now() ≥ document_expiry` | `STD` + block CDD task | OvdExpired | OVD_EXPIRED | TIMER | CMD | — |
| VERIFIED | SOURCE_REVOKED | Source revocation notice | INST | Notice reference | `STD` + material-change task for block | OvdSourceRevoked | OVD_SOURCE_REVOKED | CLIENT | IK | — |
| VERIFIED | SUPERSEDED | Newer OVD of same type verified for block | SYS:orchestrator | CDD refresh session `VERIFIED` | `STD` | OvdSuperseded | OVD_SUPERSEDED | NONE | CMD | — |

### 30.8 Raw Document Material

| State | Kind | Meaning |
|---|---|---|
| `STAGED_ENCRYPTED` | initial | Encrypted bytes stored; session in progress |
| `RETAINED` | intermediate | Kept for record-keeping until `retention_until` |
| `LEGAL_HOLD` | intermediate | Purge blocked by legal hold |
| `PURGE_PENDING` | intermediate | Scheduled for crypto-shredding |
| `PURGED` | terminal | Blob deleted and DEK destroyed |

```mermaid
stateDiagram-v2
  [*] --> STAGED_ENCRYPTED
  STAGED_ENCRYPTED --> RETAINED
  STAGED_ENCRYPTED --> PURGE_PENDING
  RETAINED --> LEGAL_HOLD
  LEGAL_HOLD --> RETAINED
  RETAINED --> PURGE_PENDING
  PURGE_PENDING --> PURGED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | STAGED_ENCRYPTED | Upload / fetch stream finished | SYS:ovd | All chunks written; DEK wrapped | Insert material + `wrapped_deks` row | RawMaterialStaged | RAW_MATERIAL_STAGED | NONE | NAT(material_digest_hmac, session_id) | Partial stream → blob and DEK removed, no row |
| STAGED_ENCRYPTED | RETAINED | Session terminal and retention required (VERIFIED, or rejected with `retain_rejected=true`) | SYS:orchestrator | — | `STD` + `retention_until` (null while owning block operational) | RawMaterialRetained | RAW_MATERIAL_RETAINED | NONE | CMD | — |
| STAGED_ENCRYPTED | PURGE_PENDING | Session terminal and retention not required | SYS:orchestrator | Policy `retain_rejected=false` (legal review) | `STD` | RawMaterialPurgeScheduled | RAW_MATERIAL_PURGE_SCHEDULED | NONE | CMD | — |
| RETAINED | LEGAL_HOLD | Place hold | INST (admin) | Reason, reference | `STD` | RawMaterialHoldPlaced | LEGAL_HOLD_PLACED | CLIENT | IK | — |
| LEGAL_HOLD | RETAINED | Release hold | INST (admin) | — | `STD` | RawMaterialHoldReleased | LEGAL_HOLD_RELEASED | CLIENT | IK | — |
| RETAINED | PURGE_PENDING | Retention elapsed, or manual purge command (Phase 1) | SYS:sweeper / INST (admin) | Not on hold; `retention_until ≤ now()` | `STD` | RawMaterialPurgeScheduled | RAW_MATERIAL_PURGE_SCHEDULED | TIMER / CLIENT | CMD / IK | Retention not elapsed → 422 |
| PURGE_PENDING | PURGED | Shred | SYS:worker | Blob deletion confirmed | `STD` + `wrapped_deks.destroyed_at`, key bytes removed | RawMaterialPurged | RAW_MATERIAL_PURGED | WORKER(20) | CMD | Blob delete fails → stays PURGE_PENDING; alert after 24 h |

### 30.9 Identity Block

| State | Kind | Meaning |
|---|---|---|
| `PROVISIONAL` | initial | Created with a session; not usable |
| `ACTIVE` | intermediate | Operational; versions appended on CDD refresh |
| `SUSPENDED` | intermediate | Under investigation |
| `CLOSED` | intermediate | Relationship ended normally |
| `REVOKED` | intermediate | Identity invalid or fraud |
| `ARCHIVED` | intermediate | No operational use; retained |
| `DISCARDED` | terminal | Provisional block of a failed session |
| `PURGED` | terminal | Retention elapsed; encrypted claims shredded |

```mermaid
stateDiagram-v2
  [*] --> PROVISIONAL
  PROVISIONAL --> PROVISIONAL: subject reserved
  PROVISIONAL --> ACTIVE
  PROVISIONAL --> DISCARDED
  ACTIVE --> ACTIVE: version appended
  ACTIVE --> SUSPENDED
  SUSPENDED --> ACTIVE
  ACTIVE --> CLOSED
  SUSPENDED --> CLOSED
  ACTIVE --> REVOKED
  SUSPENDED --> REVOKED
  CLOSED --> ARCHIVED
  REVOKED --> ARCHIVED
  ARCHIVED --> PURGED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | PROVISIONAL | INITIAL or REUSE/CLAIMS session created | SYS:orchestrator | — | Insert block | IdentityBlockProvisioned | IDENTITY_BLOCK_PROVISIONED | NONE | NAT(created_from_session_id) | — |
| PROVISIONAL | PROVISIONAL | Subject reserved: the session's duplicate check, and again immediately before deciding and before a reviewer's VERIFIED | SYS:checks / SYS:orchestrator | Block holds no other subject | `STD` + `lookup_index` set; the unique index makes the claim atomic | IdentityBlockSubjectReserved | IDENTITY_BLOCK_SUBJECT_RESERVED | NONE | CMD (one per session); a block already holding the subject is a read | Unique conflict → classified ([02 §7.2](02-identity-blocks-and-reliance-graph.md#72-contents), "Subject reservation") and decided as a duplicate |
| PROVISIONAL | ACTIVE | Session VERIFIED | SYS:orchestrator | Decision VERIFIED; claims version 1 encrypted; subject reserved | `STD` + insert version 1 + `cdd_due_at` | IdentityBlockActivated | IDENTITY_BLOCK_ACTIVATED | NONE | CMD | Cannot meet a duplicate: a VERIFIED decision is recorded only while the subject is reserved. If it ever did, the error is reported by the sweep |
| PROVISIONAL | DISCARDED | Session REJECTED / EXPIRED / CANCELLED | SYS:orchestrator | — | `STD` + `lookup_index` cleared (reservation released; DB `CHECK`) | IdentityBlockDiscarded | IDENTITY_BLOCK_DISCARDED | NONE | CMD | — |
| ACTIVE | ACTIVE | CDD refresh session VERIFIED | SYS:orchestrator | Block owned; new version differs | `STD` + insert version N+1 + material-change cascade ([02 §7.4](02-identity-blocks-and-reliance-graph.md#74-lifecycle-and-cascades)) | IdentityBlockVersionAppended | IDENTITY_BLOCK_VERSION_APPENDED | NONE | NAT(block_id, source_session_id) | — |
| ACTIVE | SUSPENDED | Suspend | INST | Reason code | `STD` + credentials ACTIVE → SUSPENDED; reference → SUSPENDED; relier links → SUSPENDED | IdentityBlockSuspended | IDENTITY_BLOCK_SUSPENDED | CLIENT | IK, VER | — |
| SUSPENDED | ACTIVE | Reinstate | INST | Reason cleared | `STD` + reverse cascade for items suspended by this block suspension | IdentityBlockReinstated | IDENTITY_BLOCK_REINSTATED | CLIENT | IK, VER | — |
| ACTIVE, SUSPENDED | CLOSED | Close relationship | INST | — | `STD` + pending issuance CANCELLED; relier links → RETENTION_ONLY; `archived_until` computed | IdentityBlockClosed | IDENTITY_BLOCK_CLOSED | CLIENT | IK, VER | — |
| ACTIVE, SUSPENDED | REVOKED | Revoke (fraud / identity invalid) | INST | Reason code | `STD` + credentials → REVOKED(`BLOCK_REVOKED`); reference → REVOKED; relier links → REVOKED; notices routed | IdentityBlockRevoked | IDENTITY_BLOCK_REVOKED | CLIENT | IK, VER | — |
| CLOSED, REVOKED | ARCHIVED | No active credentials remain | SYS:sweeper | No credential in ACTIVE / SUSPENDED | `STD` | IdentityBlockArchived | IDENTITY_BLOCK_ARCHIVED | TIMER | CMD | — |
| ARCHIVED | PURGED | Retention elapsed | SYS:sweeper | `now() ≥ retention_until`; no legal hold on linked materials | `STD` + crypto-shred version claims (C3) and credential disclosures (C5); raw materials → PURGE_PENDING | IdentityBlockPurged | IDENTITY_BLOCK_PURGED | TIMER | CMD | Hold present → skip |

### 30.10 Holder Biometric Reference

| State | Kind | Meaning |
|---|---|---|
| `ENROLLED` | initial | Template extracted and encrypted; session pending |
| `ACTIVE` | intermediate | Usable for 1:1 holder match |
| `SUSPENDED` | intermediate | Block suspended |
| `EXPIRED` | intermediate | Max age reached; awaiting destruction |
| `REVOKED` | intermediate | Consent revoked or block revoked; awaiting destruction |
| `DESTROYED` | terminal | DEK destroyed |

```mermaid
stateDiagram-v2
  [*] --> ENROLLED
  ENROLLED --> ACTIVE
  ENROLLED --> DESTROYED
  ACTIVE --> SUSPENDED
  SUSPENDED --> ACTIVE
  ACTIVE --> EXPIRED
  SUSPENDED --> EXPIRED
  ACTIVE --> REVOKED
  SUSPENDED --> REVOKED
  EXPIRED --> DESTROYED
  REVOKED --> DESTROYED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | ENROLLED | Template extracted | SYS:orchestrator | Consent `BIOMETRIC_REUSE_ENROLLMENT` GRANTED; LIVENESS and IDENTITY_MATCH for the same capture PASS; template quality ≥ threshold; not from an Aadhaar-sourced image | Insert reference (C4, `biometric` KEK) | HolderReferenceEnrolled | HOLDER_REFERENCE_ENROLLED | NONE | NAT(session_id) | Quality below threshold → no reference; credential issued without holder binding is non-presentable |
| ENROLLED | ACTIVE | Session VERIFIED | SYS:orchestrator | Same tx as block ACTIVE | `STD` + `expires_at = enrolled_at + max_age` | HolderReferenceActivated | HOLDER_REFERENCE_ACTIVATED | NONE | CMD | — |
| ENROLLED | DESTROYED | Session not verified | SYS:orchestrator | — | `STD` + DEK destroyed | HolderReferenceDestroyed | HOLDER_REFERENCE_DESTROYED | NONE | CMD | — |
| ACTIVE | SUSPENDED | Block suspended | SYS:orchestrator | — | `STD` | HolderReferenceSuspended | HOLDER_REFERENCE_SUSPENDED | NONE | CMD | — |
| SUSPENDED | ACTIVE | Block reinstated | SYS:orchestrator | Not past `expires_at` | `STD` | HolderReferenceReinstated | HOLDER_REFERENCE_REINSTATED | NONE | CMD | Past expiry → EXPIRED instead |
| ACTIVE, SUSPENDED | EXPIRED | Max age | SYS:sweeper | `now() ≥ expires_at` | `STD` | HolderReferenceExpired | HOLDER_REFERENCE_EXPIRED | TIMER | CMD | — |
| ACTIVE, SUSPENDED | REVOKED | Enrollment consent revoked (holder request via institution) or block REVOKED | INST / SYS:orchestrator | — | `STD` + credentials with this binding → REVOKED(`HOLDER_REFERENCE_REVOKED`) | HolderReferenceRevoked | HOLDER_REFERENCE_REVOKED | CLIENT / NONE | IK / CMD | — |
| EXPIRED, REVOKED | DESTROYED | Shred | SYS:worker | No in-flight `HOLDER_MATCH` lease | `STD` + DEK destroyed | HolderReferenceDestroyed | HOLDER_REFERENCE_DESTROYED | WORKER(10) | CMD | Lease held → retry after lease |

**Phase 1A implementation notes (§30.10).**

- **Expiry never outlives consent.** `expires_at` is the earlier of activation plus maximum age and the
  enrollment consent's `valid_until`, so the reference cannot outlive the consent that permits it.
- **A lapsed consent at activation.** If the consent lapsed while the session ran, block activation
  discards the reference (ENROLLED → DESTROYED) rather than activating it. The block still activates, with
  no holder binding.
- **Revoking consent.** A revoked enrollment consent destroys an ENROLLED reference at once and revokes an
  ACTIVE or SUSPENDED one.
- **Closing a block.** With no credentials to outlive in Phase 1A, closing a block revokes its reference
  as revoking the block does. Phase 1B keeps it until the last credential's `valid_until` (below).
- **Destruction.** It erases the ciphertext as well as destroying the key; the database refuses a
  destroyed reference that keeps template bytes. The "no in-flight `HOLDER_MATCH` lease" guard arrives
  with holder matching in Phase 1B.

**Phase 1B implementation notes (§30.10, Sprint 1.5 batch 8).**

- **A credential records its binding.** A credential issued with holder binding names its reference
  (`credentials.holder_reference_id`, taken from its job). K1 requires it to be the job's, and K2 keeps it.
- **A revoked reference revokes its credentials.** Withdrawing enrollment consent revokes the reference. In
  the same unit, every ACTIVE or SUSPENDED credential bound to it is REVOKED (`HOLDER_REFERENCE_REVOKED`),
  through a consent dependent in the credential package.
  - A SUPERSEDED or EXPIRED credential keeps its state: revoking one of those is the issuer's "later fraud
    finding" (§30.13).
  - A block's revocation revokes its credentials through the block cascade (`BLOCK_REVOKED`), and the
    reference with them.
- **A closed block keeps the reference its credentials need.** The reference stays ACTIVE while a
  credential bound to it is live (ACTIVE or SUSPENDED, within validity).
  - The block is archived only once none is (§30.9's guard), and archiving revokes what remains
    (`BLOCK_CLOSED`).
  - A closed block with no live bound credential ends its reference at once, as in Phase 1A.
- **A lapsed consent** expires the reference and leaves its credentials to run to their validity, which
  §14.4 already bounds by the reference's expiry.

**Phase 1B implementation note (§30.10, Sprint 1.6 batch 2).** The ENROLLED row now has its orchestrator.
Just before an initial session's block activates, the onboarding orchestrator enrolls the reference if
the holder consented, from the capture whose LIVENESS and IDENTITY_MATCH both passed. It uses a
`TemplateExtractor`: in development the stand-in, whose template names the fixture; outside dev none,
until P1.12. The product owner brought this minimum of P1.12 forward on 2026-09-19. Enrollment is
optional for the holder: no consent, no template, or a quality below the minimum leaves the block
unbound. An unreachable extractor is retried.

### 30.11 Reliance Link

| State | Kind | Meaning |
|---|---|---|
| `ACTIVE` | initial | Relier may rely; receives notices |
| `SUSPENDED` | intermediate | Under challenge or investigation |
| `EXPIRED` | intermediate | `reliance_valid_until` passed; no notices |
| `RETENTION_ONLY` | intermediate | Consent withdrawn or relier block closed; record kept |
| `REVOKED` | intermediate | Confirmed false / fraud / relier decision; record kept |
| `CLOSED` | terminal | Retention ended |
| *(reserved)* `PROPOSED`, `MATCH_EVIDENCE_PENDING`, `REJECTED` | — | Phase 5 `MATCH_DERIVED` links only; not implemented, not in DB CHECK |

```mermaid
stateDiagram-v2
  [*] --> ACTIVE
  ACTIVE --> ACTIVE: basis appended
  ACTIVE --> SUSPENDED
  SUSPENDED --> ACTIVE
  ACTIVE --> REVOKED
  SUSPENDED --> REVOKED
  ACTIVE --> EXPIRED
  EXPIRED --> ACTIVE
  ACTIVE --> RETENTION_ONLY
  SUSPENDED --> RETENTION_ONLY
  EXPIRED --> RETENTION_ONLY
  RETENTION_ONLY --> CLOSED
  REVOKED --> CLOSED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | ACTIVE | Reuse session VERIFIED | SYS:reuse | Transfer `DELIVERED`, audience = relier; session type REUSE; no existing link for `(relier_block_id, issuer_lineage_ref)` | Insert link + basis + router mapping (platform tenant) | RelianceLinkCreated | RELIANCE_LINK_CREATED | NONE | NAT(relier_block_id, issuer_lineage_ref) | Existing link → basis-append transition instead; trigger rejects inserts without valid basis |
| ACTIVE | ACTIVE | Another reuse session VERIFIED for same pair | SYS:reuse | Newer transfer `DELIVERED` | `STD` + insert basis; extend `reliance_valid_until` | RelianceLinkBasisAppended | RELIANCE_LINK_BASIS_APPENDED | NONE | NAT(link_id, transfer_session_id) | — |
| EXPIRED | ACTIVE | Reuse session VERIFIED for same pair | SYS:reuse | As above | `STD` + insert basis; new `reliance_valid_until`; router mapping active | RelianceLinkRenewed | RELIANCE_LINK_RENEWED | NONE | NAT(link_id, transfer_session_id) | — |
| ACTIVE | SUSPENDED | Relier investigation / holder challenge / trust ops / upstream notice policy | RP / HOLDER / GOV / SYS:router | Reason code (`CHALLENGED`, `UPSTREAM_REVOKED`, `INVESTIGATION`, …) | `STD` + link event | RelianceLinkSuspended | RELIANCE_LINK_SUSPENDED | CLIENT / NONE | IK / CMD | — |
| SUSPENDED | ACTIVE | Clear | RP / GOV / SYS:router | Suspension cause resolved; upstream credential not REVOKED. The router clears **only a suspension it made itself** on an upstream suspension the issuer has since reinstated (§8.4); it never clears the relier's own or the holder's (as built, Sprint 1.7) | `STD` + link event | RelianceLinkReinstated | RELIANCE_LINK_REINSTATED | CLIENT | IK, VER | Upstream revoked → 422 |
| ACTIVE, SUSPENDED | REVOKED | Revoke | RP / GOV | Reason code | `STD` + link event + router mapping inactive | RelianceLinkRevoked | RELIANCE_LINK_REVOKED | CLIENT | IK, VER | — |
| ACTIVE | EXPIRED | Reliance validity elapsed | SYS:sweeper | `now() > reliance_valid_until` | `STD` + router mapping inactive | RelianceLinkExpired | RELIANCE_LINK_EXPIRED | TIMER | CMD | — |
| ACTIVE, SUSPENDED, EXPIRED | RETENTION_ONLY | Consent WITHDRAWN (latest basis) or relier block CLOSED | SYS:consent / SYS:orchestrator | — | `STD` + router mapping inactive + notice to relier | RelianceLinkRetentionOnly | RELIANCE_LINK_RETENTION_ONLY | NONE | CMD | — |
| RETENTION_ONLY, REVOKED | CLOSED | Retention elapsed | SYS:sweeper | `now() ≥ retention_until` | `STD` | RelianceLinkClosed | RELIANCE_LINK_CLOSED | TIMER | CMD | — |

### 30.12 Issuance Job

| State | Kind | Meaning |
|---|---|---|
| `REQUESTED` | initial | Issuance requested for a block version |
| `PAYLOAD_ASSEMBLED` | intermediate | Claims chosen; salts, commitments, disclosures encrypted; status index allocated; signing object built |
| `SIGNATURE_PENDING` | intermediate | Sent (or retrying) to the institution signing agent |
| `RECEIPT_PENDING` | intermediate | Signed; awaiting transparency receipt |
| `COMPLETED` | terminal | Credential row inserted as ACTIVE |
| `FAILED` | terminal | Non-retryable failure or retry budget exhausted |
| `CANCELLED` | terminal | Cancelled before signing |

```mermaid
stateDiagram-v2
  [*] --> REQUESTED
  REQUESTED --> PAYLOAD_ASSEMBLED
  PAYLOAD_ASSEMBLED --> SIGNATURE_PENDING
  SIGNATURE_PENDING --> RECEIPT_PENDING
  RECEIPT_PENDING --> COMPLETED
  REQUESTED --> FAILED
  PAYLOAD_ASSEMBLED --> FAILED
  SIGNATURE_PENDING --> FAILED
  RECEIPT_PENDING --> FAILED
  REQUESTED --> CANCELLED
  PAYLOAD_ASSEMBLED --> CANCELLED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | REQUESTED | Session VERIFIED with `issue_credential`, or explicit request | SYS:orchestrator / ISSUER | Block `ACTIVE`; issuer `ACTIVE` and `can_issue`; holder reference `ACTIVE` when `require_holder_binding` | Insert job + outbox | IssuanceRequested | ISSUANCE_REQUESTED | CLIENT / NONE | NAT(block_id, block_version, policy_version) | 422 with reason |
| REQUESTED | PAYLOAD_ASSEMBLED | Assemble | SYS:issuance | Block still `ACTIVE`; an `ACTIVE` `credential_signing` key exists | `STD` + insert `credential_disclosures` (C5); allocate random status index (unique); store signing object | IssuancePayloadAssembled | ISSUANCE_PAYLOAD_ASSEMBLED | WORKER(5) | CMD | No active key → FAILED(`NO_ACTIVE_KEY`) |
| PAYLOAD_ASSEMBLED | SIGNATURE_PENDING | Dispatch to signing agent | SYS:issuance | — | `STD` + lease | IssuanceSignatureRequested | ISSUANCE_SIGNATURE_REQUESTED | NONE | CMD | — |
| SIGNATURE_PENDING | RECEIPT_PENDING | Signature returned | SYS:issuance (from AGENT response) | Signature verifies with registry key; `key_id` still `ACTIVE` | `STD` + store signature, `agent_counter` | CredentialSigned | CREDENTIAL_SIGNED | WORKER(backoff ≤ 24 h) while agent unavailable | CMD; agent dedupes on `job_id` | Agent refusal (schema, context, rate) → FAILED; unavailable → stay and retry |
| RECEIPT_PENDING | COMPLETED | Receipt returned | SYS:issuance (from TRUST) | Receipt valid; key not revoked at receipt `log_seq`; block still `ACTIVE` | `STD` + insert `credentials` (signed bytes, signature, receipt, IssuerCredentialRecord refs) + status event ACTIVE + status list marked dirty | CredentialIssued | CREDENTIAL_ISSUED | WORKER(backoff ≤ 24 h) | NAT(credential_digest) | Block not ACTIVE → FAILED; signed-but-unissued digest recorded for reconciliation |
| REQUESTED, PAYLOAD_ASSEMBLED, SIGNATURE_PENDING, RECEIPT_PENDING | FAILED | Non-retryable error or retry budget exhausted | SYS:issuance | — | `STD` + release status index; destroy C5 DEK; if signed: record `orphan_signature_digest` for reconciliation | IssuanceFailed | ISSUANCE_FAILED | NONE | CMD | Alert when a signature exists without a credential |
| REQUESTED, PAYLOAD_ASSEMBLED | CANCELLED | Block suspended / revoked / closed, or issuer cancels | SYS:orchestrator / ISSUER | Not yet dispatched to agent | `STD` + release index; destroy C5 DEK | IssuanceCancelled | ISSUANCE_CANCELLED | CLIENT / NONE | IK / CMD | Already dispatched → cannot cancel; goes FAILED on completion check |

**Implementation note (Sprint 1.5 batch 4).** The request row's issuer, key and holder-reference
preconditions are evaluated at assembly for jobs the orchestrator requests. A job that cannot proceed
then ends FAILED with its reason (`ISSUER_CANNOT_ISSUE`, `NO_ACTIVE_KEY`, `NO_HOLDER_REFERENCE`) rather
than being silently not requested. A job for a block version a refresh has since replaced fails
`BLOCK_VERSION_SUPERSEDED`. The agent's dedupe on `job_id` is Ed25519's determinism: a retried request
signs the same bytes to the same signature, logged again under the same job.

**Implementation note (Sprint 1.5 batch 8).**

- **An institution's request is answered at once.** For an explicit request (actor `ISSUER`), each of the
  following is a 422 with its reason, and no job is made:
  - an issuer that may not issue;
  - no ACTIVE `credential_signing` key in this environment;
  - no ACTIVE holder reference when policy requires one.
  Asking again for a job that exists returns it. The orchestrator's own requests still leave these checks to
  assembly.
- **Budgets.** Assembly is retried at most 5 times (`WORKER(5)`). Signing and receipting back off from 5 s,
  doubling to an hour, for 33 attempts: about a day (`WORKER(backoff ≤ 24 h)`).
- **`agent_counter`.** The signed step stores the counter of the agent's signing-log line beside the
  signature.
- **The holder binding.**
  - Assembly records the reference it bound (`holder_reference_id`).
  - Completion locks that reference and requires it still ACTIVE.
  - A reference revoked while the job was being signed fails the job `HOLDER_REFERENCE_REVOKED`, keeping the
    orphan digest.

**Implementation note (Sprint 1.5 batch 1).** `complete` emits `IssuanceCompleted` / `ISSUANCE_COMPLETED`.
The credential it creates emits `CredentialIssued` in the same unit, and an event name belongs to one
aggregate.

### 30.13 Credential

| State | Kind | Meaning |
|---|---|---|
| `ACTIVE` | initial | Presentable (subject to time validity) |
| `SUSPENDED` | intermediate | Temporarily not presentable |
| `SUPERSEDED` | intermediate | Replaced by a newer credential in the lineage |
| `EXPIRED` | intermediate | Past `valid_until` (informational event; time enforces) |
| `REVOKED` | terminal | Permanently not presentable |

```mermaid
stateDiagram-v2
  [*] --> ACTIVE
  ACTIVE --> SUSPENDED
  SUSPENDED --> ACTIVE
  ACTIVE --> REVOKED
  SUSPENDED --> REVOKED
  ACTIVE --> SUPERSEDED
  SUSPENDED --> SUPERSEDED
  ACTIVE --> EXPIRED
  SUSPENDED --> EXPIRED
  SUPERSEDED --> REVOKED
  EXPIRED --> REVOKED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | ACTIVE | Issuance job COMPLETED | SYS:issuance | Invariant I1 | Insert credential + status event | CredentialIssued | CREDENTIAL_ISSUED | NONE | NAT(credential_digest) | — |
| ACTIVE | SUSPENDED | Suspend | ISSUER / SYS:orchestrator (block cascade) | Reason code | Status event + projection + status list dirty + notice | CredentialSuspended | CREDENTIAL_SUSPENDED | CLIENT / NONE | IK / CMD | — |
| SUSPENDED | ACTIVE | Reinstate | ISSUER / SYS:orchestrator | `now() < valid_until`; block `ACTIVE` | Status event + list dirty + notice | CredentialReinstated | CREDENTIAL_REINSTATED | CLIENT / NONE | IK / CMD | Past validity → EXPIRED instead |
| ACTIVE, SUSPENDED | REVOKED | Revoke | ISSUER / SYS:orchestrator (block revoked, material change, reference revoked, compromise handling) | Reason code | Status event + list dirty + notice; open authorizations → INVALIDATED on next re-check | CredentialRevoked | CREDENTIAL_REVOKED | CLIENT / NONE | IK / CMD | — |
| ACTIVE, SUSPENDED | SUPERSEDED | Successor credential issued in lineage | SYS:issuance | Successor `COMPLETED` with `supersedes = this` | Status event + list dirty + notice | CredentialSuperseded | CREDENTIAL_SUPERSEDED | NONE | CMD | — |
| ACTIVE, SUSPENDED | EXPIRED | Validity elapsed | SYS:sweeper | `now() ≥ valid_until` | Status event (no list change; time enforces) | CredentialExpired | CREDENTIAL_EXPIRED | TIMER | CMD | — |
| SUPERSEDED, EXPIRED | REVOKED | Later fraud finding | ISSUER | Reason code | Status event + list dirty + notice | CredentialRevoked | CREDENTIAL_REVOKED | CLIENT | IK | — |

### 30.14 Credential Transfer Session

| State | Kind | Meaning |
|---|---|---|
| `REQUESTED` | initial | RP created a claims request; request code issued |
| `HOLDER_ENGAGED` | intermediate | Holder redeemed the request code |
| `CREDENTIAL_SELECTED` | intermediate | Holder redeemed an issuer share code |
| `ISSUER_SIGNATURE_VERIFIED` | intermediate | Assertion A passed |
| `CREDENTIAL_VALIDATED` | intermediate | Assertion B passed; consent artefact REQUESTED |
| `CONSENT_CAPTURED` | intermediate | Holder confirmed platform-rendered consent |
| `HOLDER_VERIFICATION_PENDING` | intermediate | Challenge issued; capture evaluation pending or retrying |
| `HOLDER_VERIFIED` | intermediate | Assertions C1 + C2 passed on one capture; consent GRANTED |
| `PRE_DISCLOSURE_ACCEPTED` | intermediate | Assertion E passed |
| `AUTHORIZED` | intermediate | Re-checks passed; authorization ISSUED; consent CONSUMED; presentation receipt signed |
| `DELIVERY_PENDING` | intermediate | Delivery AVAILABLE for RP retrieval |
| `DELIVERED` | terminal | Claims materialised into RP custody |
| `CONSENT_DENIED` | terminal | Holder declined |
| `CANCELLED` | terminal | Holder or RP cancelled |
| `EXPIRED` | terminal | Transfer TTL elapsed |
| `CREDENTIAL_SIGNATURE_INVALID` | terminal | Authenticity INVALID |
| `CREDENTIAL_INVALID` | terminal | SUSPECT, suspended, superseded, environment mismatch, or assurance below minimum |
| `CREDENTIAL_REVOKED` | terminal | Status REVOKED |
| `CREDENTIAL_EXPIRED` | terminal | Past `valid_until` |
| `INCONCLUSIVE` | terminal | UNKNOWN after retries (trust data stale, holder verification unknown, reference unavailable) |
| `LIVENESS_FAILED` | terminal | Liveness FAIL or capture integrity FAIL |
| `HOLDER_MISMATCH` | terminal | Liveness PASS, holder match FAIL |
| `POLICY_REJECTED` | terminal | RP pre-disclosure policy rejected |
| `CONSENT_REVOKED` | terminal | Holder revoked consent before authorization |
| `AUTHORIZATION_REVOKED` | terminal | Release re-check failed after authorization |
| `DELIVERY_EXPIRED` | terminal | Authorization expired before retrieval |

Diagram: [04 §15.3](04-credential-and-presentation.md#153-lifecycle-summary). Relying-party projection:
[04 §15.6](04-credential-and-presentation.md#156-relying-party-projection-no-status-oracle).

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | REQUESTED | Create request | RP | RP `ACTIVE`, `can_rely`; purpose allowed; `requested_claims` valid; `rp_nonce` 128-bit and unused by this RP | Insert transfer + request code ISSUED (hashed) | TransferRequested | TRANSFER_REQUESTED | CLIENT | IK, NAT(rp_institution_id, rp_nonce_digest) | 422 with reason |
| REQUESTED | HOLDER_ENGAGED | Redeem request code | HOLDER | Code ISSUED, unexpired; redemption attempts within limit | `STD` + code REDEEMED + insert holder session (`ENGAGED`) | TransferHolderEngaged | TRANSFER_HOLDER_ENGAGED | CLIENT | NAT(code single use) | Invalid code → uniform 404, attempt counter |
| HOLDER_ENGAGED | CREDENTIAL_SELECTED | Redeem issuer share code | HOLDER | Share code ISSUED, unexpired; issuer `ACTIVE`, `can_issue`; credential has `holder_binding`; lineage not throttled | `STD` + share code REDEEMED + set credential and issuer; holder session `SELECTED`; issuer chain gets `SHARE_CODE_REDEEMED` without RP identity | TransferCredentialSelected | TRANSFER_CREDENTIAL_SELECTED | CLIENT | NAT(code single use) | Throttled → 429; no binding → 422 `CREDENTIAL_NOT_PRESENTABLE` |
| CREDENTIAL_SELECTED | ISSUER_SIGNATURE_VERIFIED | Verifier VALID | SYS:transfer | Verdict `VALID` ([06 §20.4](06-signatures-trust-registry-keys.md#204-verification-algorithm-relying-party-verifier)) | `STD` + evidence `CREDENTIAL_AUTHENTICITY` PASS | SignatureVerificationCompleted | SIGNATURE_VERIFICATION_COMPLETED | NONE | CMD | — |
| CREDENTIAL_SELECTED | CREDENTIAL_SIGNATURE_INVALID | Verifier INVALID | SYS:transfer | Verdict `INVALID` | `STD` + evidence FAIL | TransferRejected | TRANSFER_REJECTED | NONE | CMD | — |
| CREDENTIAL_SELECTED | CREDENTIAL_INVALID | Verifier SUSPECT, or `HG-ENV` fails | SYS:transfer | Policy `allow_suspect_credentials=false` | `STD` + evidence FAIL | TransferRejected | TRANSFER_REJECTED | NONE | CMD | — |
| CREDENTIAL_SELECTED | INCONCLUSIVE | Verifier UNKNOWN persists | SYS:transfer | 3 attempts over ≥ 2 min returned UNKNOWN | `STD` + evidence UNKNOWN | TransferInconclusive | TRANSFER_INCONCLUSIVE | WORKER(3) before this transition | CMD | — |
| ISSUER_SIGNATURE_VERIFIED | CREDENTIAL_VALIDATED | Status and validity pass | SYS:transfer | Fresh status list ACTIVE; `valid_from ≤ now < valid_until`; not superseded; assurance ≥ minimum | `STD` + evidence `CREDENTIAL_VALIDITY` PASS + consent REQUESTED | TransferCredentialValidated | TRANSFER_CREDENTIAL_VALIDATED | NONE | CMD | — |
| ISSUER_SIGNATURE_VERIFIED | CREDENTIAL_REVOKED | Status REVOKED | SYS:transfer | — | `STD` + evidence FAIL | TransferRejected | TRANSFER_REJECTED | NONE | CMD | — |
| ISSUER_SIGNATURE_VERIFIED | CREDENTIAL_EXPIRED | Past validity | SYS:transfer | — | `STD` + evidence FAIL | TransferRejected | TRANSFER_REJECTED | NONE | CMD | — |
| ISSUER_SIGNATURE_VERIFIED | CREDENTIAL_INVALID | SUSPENDED, SUPERSEDED, or assurance below minimum | SYS:transfer | — | `STD` + evidence FAIL | TransferRejected | TRANSFER_REJECTED | NONE | CMD | — |
| ISSUER_SIGNATURE_VERIFIED | INCONCLUSIVE | Status list stale persists | SYS:transfer | 3 attempts over ≥ 2 min stale | `STD` + evidence UNKNOWN(`TRUST_DATA_STALE`) | TransferInconclusive | TRANSFER_INCONCLUSIVE | WORKER(3) before this transition | CMD | — |
| CREDENTIAL_VALIDATED | CONSENT_CAPTURED | Holder confirms consent | HOLDER | Consent REQUESTED; `rendered_text_digest` matches catalogue; holder session `SELECTED` | `STD` + consent CAPTURED | ConsentCaptured | CONSENT_CAPTURED | CLIENT | IK (holder page token) | Digest mismatch → 422 |
| CREDENTIAL_VALIDATED | CONSENT_DENIED | Holder declines | HOLDER | Consent REQUESTED | `STD` + consent DENIED | ConsentDenied, TransferRejected | CONSENT_DENIED | CLIENT | IK | — |
| CONSENT_CAPTURED | HOLDER_VERIFICATION_PENDING | Request capture challenge | HOLDER | Attempts < cap; lineage not throttled | `STD` + challenge ISSUED (embeds `consent_artefact_digest`) | HolderVerificationChallengeIssued | HOLDER_CHALLENGE_ISSUED | CLIENT | IK | Throttled → 429 |
| HOLDER_VERIFICATION_PENDING | HOLDER_VERIFICATION_PENDING | UNKNOWN result, new attempt | HOLDER / SYS:transfer | Liveness or match UNKNOWN; `holder_verification_attempts < 3` | `STD` + attempt counter +1; previous challenge REDEEMED; new challenge ISSUED on holder request | HolderVerificationRetry | HOLDER_VERIFICATION_RETRY | CLIENT | IK | — |
| HOLDER_VERIFICATION_PENDING | HOLDER_VERIFIED | Capture evaluated PASS/PASS | SYS:transfer | LIVENESS PASS and HOLDER_MATCH PASS with the same `capture_id` and `challenge_id`; `HG-CAPTURE` PASS; challenge unredeemed and in time; consent CAPTURED with matching digest | `STD` + challenge REDEEMED + evidence recorded + consent GRANTED; holder session `VERIFIED_HOLDER` | LivenessCompleted, HolderMatchCompleted, HolderVerified, ConsentGranted | HOLDER_VERIFIED | NONE | NAT(challenge_id) | Any guard fails → evaluate failure transitions |
| HOLDER_VERIFICATION_PENDING | LIVENESS_FAILED | Liveness FAIL or capture integrity FAIL | SYS:transfer | — | `STD` + challenge REDEEMED + evidence FAIL + consent REVOKED(`SESSION_FAILED`) + lineage failure counter | LivenessCompleted, TransferRejected | TRANSFER_LIVENESS_FAILED | NONE | NAT(challenge_id) | — |
| HOLDER_VERIFICATION_PENDING | HOLDER_MISMATCH | Liveness PASS, match FAIL | SYS:transfer | Same capture | `STD` + challenge REDEEMED + evidence + consent REVOKED(`SESSION_FAILED`) + lineage failure counter (throttle, holder notice via issuer channel without RP) | HolderMatchCompleted, TransferRejected | TRANSFER_HOLDER_MISMATCH | NONE | NAT(challenge_id) | — |
| HOLDER_VERIFICATION_PENDING | INCONCLUSIVE | UNKNOWN after max attempts, or reference unavailable | SYS:transfer | Attempts = 3, or reference not `ACTIVE` | `STD` + consent REVOKED(`SESSION_FAILED`) | TransferInconclusive | TRANSFER_INCONCLUSIVE | NONE | CMD | — |
| HOLDER_VERIFIED | PRE_DISCLOSURE_ACCEPTED | RP policy ACCEPT | SYS:transfer | `HG-ISSUER-TRUST`, `HG-RELIANCE-BASIS`, provenance rules pass | `STD` + Decision FINAL(`PRE_DISCLOSURE`, ACCEPT) | TransferPreDisclosureAccepted | TRANSFER_PRE_DISCLOSURE_ACCEPTED | NONE | CMD | — |
| HOLDER_VERIFIED | POLICY_REJECTED | RP policy REJECT | SYS:transfer | — | `STD` + Decision FINAL(REJECT) + consent REVOKED(`SESSION_FAILED`) | TransferRejected | TRANSFER_POLICY_REJECTED | NONE | CMD | — |
| HOLDER_VERIFIED, PRE_DISCLOSURE_ACCEPTED | CONSENT_REVOKED | Holder revokes before authorization, or the §15.7 re-check finds the consent no longer GRANTED | HOLDER / SYS:transfer | Consent GRANTED (holder) / consent not GRANTED (re-check) | `STD` + consent REVOKED(`HOLDER_REVOKED`) | ConsentRevoked, TransferRejected | CONSENT_REVOKED | CLIENT | IK | — |
| PRE_DISCLOSURE_ACCEPTED | AUTHORIZED | Authorize | SYS:transfer | Re-checks ([04 §15.7](04-credential-and-presentation.md#157-re-checks-at-authorization-and-release)) pass; presentation receipt signed by TRUST | `STD` + authorization ISSUED + consent CONSUMED + holder and credential evidence CONSUMED + store presentation receipt | TransferAuthorized | TRANSFER_AUTHORIZED | WORKER(5) while trust signer unavailable | CMD | Re-check failure → specific terminal below |
| PRE_DISCLOSURE_ACCEPTED | CREDENTIAL_REVOKED | Re-check: REVOKED | SYS:transfer | — | `STD` + consent REVOKED(`SESSION_FAILED`) | TransferRejected | TRANSFER_REJECTED | NONE | CMD | — |
| PRE_DISCLOSURE_ACCEPTED | CREDENTIAL_INVALID | Re-check: SUSPENDED, SUPERSEDED, or key compromise window | SYS:transfer | — | `STD` + consent REVOKED(`SESSION_FAILED`) | TransferRejected | TRANSFER_REJECTED | NONE | CMD | — |
| PRE_DISCLOSURE_ACCEPTED | CREDENTIAL_EXPIRED | Re-check: validity elapsed | SYS:transfer | — | `STD` + consent REVOKED(`SESSION_FAILED`) | TransferRejected | TRANSFER_REJECTED | NONE | CMD | — |
| AUTHORIZED | DELIVERY_PENDING | Create delivery | SYS:delivery | Authorization ISSUED | `STD` + delivery AVAILABLE | DeliveryAvailable | DELIVERY_AVAILABLE | WORKER(10) | NAT(authorization_id) | — |
| AUTHORIZED | AUTHORIZATION_REVOKED | Invalidation before delivery created | SYS:delivery | Authorization INVALIDATED | `STD` | TransferAuthorizationRevoked | TRANSFER_AUTHORIZATION_REVOKED | NONE | CMD | — |
| DELIVERY_PENDING | DELIVERED | Delivery MATERIALIZED | SYS:delivery (on RP retrieval) | Release re-checks EP6 pass | `STD` + delivery MATERIALIZED + authorization EXERCISED | TransferDelivered, CredentialPresented | TRANSFER_DELIVERED | NONE | NAT(delivery_id) | Re-check failure → AUTHORIZATION_REVOKED |
| DELIVERY_PENDING | AUTHORIZATION_REVOKED | Release re-check fails or consent WITHDRAWN | SYS:delivery | — | `STD` + delivery REVOKED + authorization INVALIDATED | TransferAuthorizationRevoked | TRANSFER_AUTHORIZATION_REVOKED | NONE | CMD | — |
| DELIVERY_PENDING | DELIVERY_EXPIRED | Authorization expired before retrieval | SYS:sweeper | `now() > authorization.expires_at` | `STD` + delivery EXPIRED + authorization EXPIRED | TransferDeliveryExpired | TRANSFER_DELIVERY_EXPIRED | TIMER | CMD | — |
| REQUESTED, HOLDER_ENGAGED, CREDENTIAL_SELECTED, ISSUER_SIGNATURE_VERIFIED, CREDENTIAL_VALIDATED, CONSENT_CAPTURED, HOLDER_VERIFICATION_PENDING, HOLDER_VERIFIED, PRE_DISCLOSURE_ACCEPTED | CANCELLED | Cancel | HOLDER / RP | — | `STD` + consent (if CAPTURED or GRANTED) REVOKED(`SESSION_CANCELLED`); open codes and challenges REVOKED | TransferCancelled | TRANSFER_CANCELLED | CLIENT | IK, VER | — |
| REQUESTED, HOLDER_ENGAGED, CREDENTIAL_SELECTED, ISSUER_SIGNATURE_VERIFIED, CREDENTIAL_VALIDATED, CONSENT_CAPTURED, HOLDER_VERIFICATION_PENDING, HOLDER_VERIFIED, PRE_DISCLOSURE_ACCEPTED | EXPIRED | Transfer TTL elapsed (default 30 min) | SYS:sweeper | `now() > expires_at` | `STD` + consent (non-terminal) EXPIRED; codes and challenges EXPIRED | TransferExpired | TRANSFER_EXPIRED | TIMER | CMD | — |

### 30.15 Consent

`TRANSFER_DISCLOSURE` uses the full table. Institution-asserted onboarding types use the rows marked *(onboarding types)*.

| State | Kind | Meaning |
|---|---|---|
| `REQUESTED` | initial | Artefact drafted for a validated credential |
| `CAPTURED` | intermediate | Holder confirmed on platform page; not yet usable |
| `GRANTED` | intermediate | Usable (transfer: bound to verified holder) |
| `CONSUMED` | intermediate | Used once; may be withdrawn |
| `WITHDRAWN` | terminal | Withdrawn after use |
| `DENIED` | terminal | Holder declined |
| `EXPIRED` | terminal | Validity elapsed before use |
| `REVOKED` | terminal | Revoked before use (holder or session termination) |

```mermaid
stateDiagram-v2
  [*] --> REQUESTED
  [*] --> GRANTED: onboarding types
  REQUESTED --> CAPTURED
  REQUESTED --> DENIED
  CAPTURED --> GRANTED
  GRANTED --> CONSUMED
  CONSUMED --> WITHDRAWN
  CAPTURED --> REVOKED
  GRANTED --> REVOKED
  REQUESTED --> EXPIRED
  CAPTURED --> EXPIRED
  GRANTED --> EXPIRED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | REQUESTED | Transfer CREDENTIAL_VALIDATED | SYS:transfer | Credential and claims resolved | Insert artefact (immutable fields) | ConsentRequested | CONSENT_REQUESTED | NONE | NAT(transfer_session_id) | — |
| — | GRANTED | *(onboarding types)* Institution records consent from its channel | INST | Consent type ∈ {`BIOMETRIC_REUSE_ENROLLMENT`, `SOURCE_DOCUMENT_FETCH`, `BIOMETRIC_AUTH`}; session non-terminal | Insert artefact | ConsentGranted | CONSENT_GRANTED | CLIENT | IK | — |
| REQUESTED | CAPTURED | Holder confirms | HOLDER | Rendered text digest matches | `STD` | ConsentCaptured | CONSENT_CAPTURED | CLIENT | IK | — |
| REQUESTED | DENIED | Holder declines | HOLDER | — | `STD` | ConsentDenied | CONSENT_DENIED | CLIENT | IK | — |
| CAPTURED | GRANTED | Transfer HOLDER_VERIFIED | SYS:transfer | Same tx; challenge digest matches artefact | `STD` | ConsentGranted | CONSENT_GRANTED | NONE | CMD | Guard failure aborts the whole HOLDER_VERIFIED transaction |
| GRANTED | CONSUMED | Transfer AUTHORIZED / *(onboarding types)* consent used by check | SYS:transfer / SYS:worker | Not expired | `STD` | ConsentConsumed | CONSENT_CONSUMED | NONE | NAT(consent_id) single use | Already consumed → 409 |
| CONSUMED | WITHDRAWN | Holder withdraws after use | HOLDER (new verified holder session) | Type `TRANSFER_DISCLOSURE` | `STD` + deliveries AVAILABLE → REVOKED; authorization INVALIDATED; links → RETENTION_ONLY; notice to recipient | ConsentWithdrawn | CONSENT_WITHDRAWN | CLIENT | IK | — |
| CAPTURED, GRANTED | REVOKED | Holder revokes before use, transfer terminated, or *(onboarding types)* holder revokes via institution | HOLDER / SYS:transfer / INST | Reason ∈ {`HOLDER_REVOKED`, `SESSION_CANCELLED`, `SESSION_FAILED`} | `STD` (+ reference REVOKED for `BIOMETRIC_REUSE_ENROLLMENT`) | ConsentRevoked | CONSENT_REVOKED | CLIENT / NONE | IK / CMD | — |
| REQUESTED, CAPTURED, GRANTED | EXPIRED | Validity elapsed or transfer EXPIRED | SYS:sweeper / SYS:transfer | `now() > valid_until` | `STD` | ConsentExpired | CONSENT_EXPIRED | TIMER | CMD | — |

**Phase 1A implementation note (§30.15).** Only the *(onboarding types)* rows are built: `GRANTED`
(created by the institution), `CONSUMED` (for `SOURCE_DOCUMENT_FETCH` and `BIOMETRIC_AUTH` only; the
database refuses a consumed enrollment consent), `REVOKED` and `EXPIRED`. `CONSUMED` is terminal until
Phase 1B adds withdrawal. The scope and validity columns are immutable.

**Carried into Phase 1B.** In Phase 1A, `GRANTED` is an *initial* state. Phase 1B's `CAPTURED → GRANTED`
transition targets it, and the kernel does not allow transitions into initial states. Phase 1B must
therefore either allow creation into an intermediate state or split the two grant paths.

### 30.16 Authorization

| State | Kind | Meaning |
|---|---|---|
| `ISSUED` | initial | Permission to materialise specific claims to the audience |
| `EXERCISED` | terminal | Delivery materialised |
| `EXPIRED` | terminal | Not exercised in time |
| `INVALIDATED` | terminal | Credential, consent, key or institution condition changed |

```mermaid
stateDiagram-v2
  [*] --> ISSUED
  ISSUED --> EXERCISED
  ISSUED --> EXPIRED
  ISSUED --> INVALIDATED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | ISSUED | Transfer AUTHORIZED | SYS:transfer | Consent GRANTED; re-checks pass | Insert authorization | AuthorizationIssued | AUTHORIZATION_ISSUED | NONE | NAT(transfer_session_id) | — |
| ISSUED | EXERCISED | Delivery MATERIALIZED | SYS:delivery | Release re-checks pass; `max_materializations` not reached | `STD` | AuthorizationExercised | AUTHORIZATION_EXERCISED | NONE | NAT(authorization_id) | — |
| ISSUED | EXPIRED | Expiry | SYS:sweeper | `now() > expires_at` | `STD` | AuthorizationExpired | AUTHORIZATION_EXPIRED | TIMER | CMD | — |
| ISSUED | INVALIDATED | Credential revoked/suspended, consent withdrawn, key compromised, institution suspended | SYS:delivery / SYS:consent / SYS:router | Reason code | `STD` | AuthorizationInvalidated | AUTHORIZATION_INVALIDATED | NONE | CMD | — |

### 30.17 Delivery

| State | Kind | Meaning |
|---|---|---|
| `AVAILABLE` | initial | Ready for RP retrieval |
| `MATERIALIZED` | terminal | Claims re-encrypted into RP custody |
| `EXPIRED` | terminal | Authorization expired |
| `REVOKED` | terminal | Release re-check failed or consent withdrawn |

```mermaid
stateDiagram-v2
  [*] --> AVAILABLE
  AVAILABLE --> MATERIALIZED
  AVAILABLE --> EXPIRED
  AVAILABLE --> REVOKED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | AVAILABLE | Transfer AUTHORIZED → DELIVERY_PENDING | SYS:delivery | Authorization ISSUED | Insert delivery | DeliveryAvailable | DELIVERY_AVAILABLE | WORKER(10) | NAT(authorization_id) | — |
| AVAILABLE | MATERIALIZED | RP retrieves | RP (triggers SYS:delivery) | EP6: authorization ISSUED, unexpired, audience = principal; consent CONSUMED not WITHDRAWN; credential ACTIVE per status events; key not compromised for receipt position | `STD` + unwrap C5 (`MATERIALIZATION`), insert `delivered_claims` (C6 under RP KEK), authorization EXERCISED, transfer DELIVERED; return claims | DeliveryMaterialized | DELIVERY_MATERIALIZED | CLIENT | NAT(delivery_id); a repeat GET returns stored C6 without re-materialising | Re-check fails → REVOKED |
| AVAILABLE | EXPIRED | Authorization expired | SYS:sweeper | — | `STD` | DeliveryExpired | DELIVERY_EXPIRED | TIMER | CMD | — |
| AVAILABLE | REVOKED | Re-check failure or consent WITHDRAWN | SYS:delivery / SYS:consent | — | `STD` + authorization INVALIDATED | DeliveryRevoked | DELIVERY_REVOKED | NONE | CMD | — |

### 30.18 ScoreResult

| State | Kind | Meaning |
|---|---|---|
| `GENERATED` | intermediate | Engine produced a score |
| `NOT_SCORED` | terminal | Hard gate failed; engine not called |
| `ERRORED` | intermediate | Engine or contract failure |
| `SUPERSEDED` | terminal | Replaced by a re-score during manual review |

```mermaid
stateDiagram-v2
  [*] --> GENERATED
  [*] --> NOT_SCORED
  [*] --> ERRORED
  GENERATED --> SUPERSEDED
  ERRORED --> SUPERSEDED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | GENERATED | Engine returns | SYS:orchestrator | Input valid; gates passed | Insert result with versions and `input_hash` | ScoreGenerated | SCORE_GENERATED | NONE | NAT(session_id, input_hash, model_version) | — |
| — | NOT_SCORED | Hard gate FAIL | SYS:orchestrator | — | Insert result | ScoreNotComputed | SCORE_NOT_SCORED | NONE | NAT(session_id, `NOT_SCORED`) | — |
| — | ERRORED | Engine error or contract violation | SYS:orchestrator | — | Insert result with reason | ScoreErrored | SCORE_ERRORED | NONE | NAT(session_id, input_hash, model_version), **except an engine fault: CMD** | Alert |
| GENERATED, ERRORED | SUPERSEDED | Re-score in manual review | SYS:orchestrator | New result for same session | Update status + `superseded_by` | ScoreSuperseded | SCORE_SUPERSEDED | NONE | CMD | — |

**The natural key and the engine-fault exception (as built, Sprint 1.9).** `NAT(session_id,
input_hash, model_version)` rests on determinism: the same input under the same model is the same
result, so a second row would be noise. That holds for every result that is a *function of its
input* — a score, a `MISSING_FEATURE`, an `INPUT_OUT_OF_RANGE` — and fails for the three reasons
that describe the engine rather than the input: `ENGINE_FAILED`, `TIMEOUT` and
`MODEL_VERSION_UNAVAILABLE`.

An engine fault is therefore idempotent on the **command** alone: a redelivered message writes
nothing new, but a genuinely new attempt at the same input may record a different result. Without
this, a broken engine's verdict was the permanent answer for that input and
[§39's F6](13-end-to-end-flows.md#39-failure-and-recovery-matrix) recovery — "fix engine; rescore" —
could not be carried out. Enforced in the database by migration `000038`, whose partial unique index
excludes engine faults, and in `Scorer.RecordIn`. The same distinction gates `RequestRescore`: an
engine fault may be re-scored with no new evidence, a missing feature may not, so a reviewer still
cannot re-roll an incomplete session. Found by T-FR-06, which could not otherwise reach the recovery
the design claims.

### 30.19 Decision

| State | Kind | Meaning |
|---|---|---|
| `FINAL` | intermediate | Recorded outcome; can be superseded only when outcome is `MANUAL_REVIEW` |
| `SUPERSEDED` | terminal | Replaced by a manual-review resolution or re-score decision |

```mermaid
stateDiagram-v2
  [*] --> FINAL
  FINAL --> SUPERSEDED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | FINAL | Policy `Decide` / reviewer resolution / pre-disclosure evaluation | SYS:orchestrator / REVIEWER / SYS:transfer | Gate results and versions present | Insert decision | DecisionRecorded | DECISION_RECORDED | NONE / CLIENT | CMD / IK | — |
| FINAL | SUPERSEDED | Resolution or re-score decision recorded | SYS:orchestrator / REVIEWER | Prior outcome `MANUAL_REVIEW` | Update status + `superseded_by` | DecisionSuperseded | DECISION_SUPERSEDED | NONE | CMD | Prior outcome not MANUAL_REVIEW → 409 |

### 30.20 Audit Record and Checkpoint

| State | Kind | Meaning |
|---|---|---|
| `APPENDED` | initial | Audit record in tenant chain |
| `CHECKPOINTED` | terminal | Covered by a signed tenant checkpoint |
| `ISSUED` *(checkpoint)* | initial | Checkpoint signed |
| `ACKNOWLEDGED` *(checkpoint)* | terminal | Institution downloaded and acknowledged it (stored outside platform) |

```mermaid
stateDiagram-v2
  state "Audit record" as AR {
    [*] --> APPENDED
    APPENDED --> CHECKPOINTED
  }
  state "Audit checkpoint" as AC {
    [*] --> ISSUED
    ISSUED --> ACKNOWLEDGED
  }
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | APPENDED | Any transition (kernel) | SYS:kernel | Chain head row locked (sorted tenant order) | Insert record with `seq`, `prev_hash`, `record_hash` | — | *(the record itself)* | NONE | NAT(event_id) | Lock timeout → whole transition CONFLICT, retried |
| APPENDED | CHECKPOINTED | Tenant checkpoint job | SYS:audit + TRUST | Every 1000 records or 5 min | Insert `audit_checkpoints` (ISSUED) signed with `registry_ops` (context `ukyc/audit-checkpoint/v1`); mark records | AuditCheckpointIssued | AUDIT_CHECKPOINT_ISSUED | TIMER | NAT(tenant_id, checkpoint_seq) | Signer unavailable → next run |
| — | ISSUED | Checkpoint created (same tx as above) | SYS:audit | — | Insert checkpoint | AuditCheckpointIssued | AUDIT_CHECKPOINT_ISSUED | TIMER | NAT(tenant_id, checkpoint_seq) | — |
| ISSUED | ACKNOWLEDGED | Institution acknowledges download | INST (`audit_reader`) | Checkpoint belongs to tenant; `head_hash` echoed | `STD` | AuditCheckpointAcknowledged | AUDIT_CHECKPOINT_ACKNOWLEDGED | CLIENT | IK | Hash mismatch → 422 + integrity alert |

**Phase 1A implementation notes (§30.20)** (`internal/kernel/checkpoint`, migration 000015).

- **States without updates.** `audit_records` and `audit_checkpoints` are append-only (§31), so neither
  transition updates a row. A record is CHECKPOINTED when a checkpoint's `last_seq` covers its `seq`. A
  checkpoint is ACKNOWLEDGED when a row exists in the append-only `audit_checkpoint_acknowledgments`.
- **The database admits only a true checkpoint.** A new checkpoint must be the next number, cover a later
  record than the one before, and carry that record's actual hash.
- **Who runs it.** The gateway's `audit-checkpoints` job (`internal/service`) walks the chains it is
  responsible for and issues each one that is due. Nothing external schedules it.
- **Cadence.** A checkpoint is issued every 1000 records or every 5 minutes. The checkpointer's own
  ISSUED and ACKNOWLEDGED records do not count, so an idle tenant is not checkpointed forever. Concurrent
  issuers settle on one checkpoint per head.
- **Acknowledgment.** It fails with an integrity alert on the chain in two cases: the echoed head is not
  the checkpoint's, or the chain no longer holds that head at `last_seq`. The second case means a rewrite
  after the checkpoint, detected even if every hash was recomputed.
- **Signing key.** Checkpoints are signed by a `registry_ops` key from the local keyring
  (`trustctl keyring platform`). The public key stored beside a checkpoint is not trusted. In Phase 1A
  institutions pin the key out of band (`trustctl audit verify --pin-key`); the Phase 1B registry
  certifies it with `ROOT_CERTIFICATION`.

### 30.21 Single-Use Tokens

Applies to request codes, share codes, capture challenges and registry nonces.

| State | Kind | Meaning |
|---|---|---|
| `ISSUED` | initial | Usable once until `expires_at` |
| `REDEEMED` | terminal | Used |
| `EXPIRED` | terminal | Not used in time |
| `REVOKED` | terminal | Cancelled (transfer cancelled, issuer revoked share code) |

```mermaid
stateDiagram-v2
  [*] --> ISSUED
  ISSUED --> REDEEMED
  ISSUED --> EXPIRED
  ISSUED --> REVOKED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | ISSUED | Create token | RP (request code via transfer) / ISSUER (share code) / SYS:transfer (challenge) / SYS:trust (nonce) | Parent aggregate in required state; share code: credential `ACTIVE` | Insert token (hash only; 128-bit+ random) | TokenIssued | TOKEN_ISSUED | CLIENT / NONE | IK / CMD | — |
| ISSUED | REDEEMED | Use token | HOLDER / SYS | Unexpired; parent state allows | `STD` (atomic with the consuming transition) | TokenRedeemed | TOKEN_REDEEMED | NONE | NAT(token_id) | Second use → uniform 404 + attempt counter |
| ISSUED | EXPIRED | TTL | SYS:sweeper | `now() > expires_at` | `STD` | TokenExpired | TOKEN_EXPIRED | TIMER | CMD | Also rejected lazily at use |
| ISSUED | REVOKED | Parent cancelled / issuer revokes | SYS / ISSUER | — | `STD` | TokenRevoked | TOKEN_REVOKED | CLIENT / NONE | IK / CMD | — |
