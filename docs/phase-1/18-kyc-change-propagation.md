# 18. KYC Change Propagation and Dependent-System Synchronisation

- **Status:** Proposed (2026-09-18), from a product-owner requirement. Decision record:
  [ADR-026](adr/ADR-026-kyc-change-propagation.md).
- **Phase:** 1B, epic **P1.14** ([16 §44](16-phase-boundaries-and-roadmap.md#44-implementation-roadmap)). It
  needs credentials, the issuer's signing key, the verifier and reliance links, none of which exist before
  Gate 1A. Nothing here is built in Phase 1A except the foundations listed in [§A.3](#a3-what-phase-1a-already-provides).
- **Extends:** [02 §7.3](02-identity-blocks-and-reliance-graph.md#73-versioning-and-cdd-refresh) (block
  versions), [02 §8.4](02-identity-blocks-and-reliance-graph.md#84-status-notice-routing) (notice routing),
  [04 §14.5](04-credential-and-presentation.md#145-immutability-and-re-issuance) (re-issuance),
  [10 §30.13](10-state-machines.md#3013-credential) (credential status). Where this document is more specific,
  it governs.

## A. Requirement and Principles

### A.1 The requirement

A customer's verified information can legitimately change after it has been verified, signed and reused.
For example, Bank A verified an address, issued credential C1, and Bank B and Bank C have relied on C1 since.
The change must flow through the system without rewriting any of that history:

```
customer change → validation → re-verification → Identity Block V2 → credential C2, signed by Bank A
  → C1 SUPERSEDED → impact analysis → dependents identified → KYCIdentityChanged → minimal notice
  → authorised retrieval → dependent verifies Bank A's signature → dependent updates its own state
  → acknowledgement recorded
```

### A.2 Principles

1. **History is never rewritten.** These are immutable: block versions, credentials, score results,
   decisions, evidence and audit records. A change adds a block version, a credential and events. A newer
   credential does not "reverse" the decision behind the older one: that decision remains the record of
   what was verified, when, and on what evidence.
2. **Currency is separate from history.** Which block version and which credential are *current* is
   derived: the block's `current_version_no`, and the credential lineage's highest `lineage_seq` in status
   `ACTIVE`. Neither changes what an older record says.
3. **Lineage is explicit.** Every successor names its predecessor (`supersedes`), and every step carries a
   monotonic sequence number. Ordering is decided by sequence numbers, never by timestamps.
4. **`SUPERSEDED` and `REVOKED` mean different things.**
   - `SUPERSEDED`: a newer valid credential exists, and the old one was true when issued.
   - `REVOKED`: the credential must no longer be relied upon.
   - Lineage records succession; status records whether reliance is still permitted. A credential can be
     both succeeded and revoked (a material change, [§D.3](#d3-material-and-non-material-changes)).
5. **The issuer stays blind.** Bank A never learns who relies on its credentials: no names, no counts, no
   delivery states ([ADR-021](adr/ADR-021-relier-owned-presentation-derived-links.md); OD-9). Impact
   analysis and delivery tracking run in the platform router, in the platform tenant, as for status
   notices today.
6. **Connection is not permission.** An institution receives an update only through a reliance link it owns
   (created by a holder-consented presentation), in a state and under a consent that cover updates.
   Nothing is broadcast.
7. **Notify minimally, deliver by authorisation.** The notice says *that* something changed and *which
   claim names in the dependent's own scope*. It never carries values. Values move only through an
   authorised, re-checked delivery, or through a new holder presentation.
8. **Durable, idempotent, ordered.** Every step is an FSM transition, with its event and outbox row in the
   same transaction ([ADR-025](adr/ADR-025-static-fsm-tables-and-transactional-audit.md)). Every consumer
   deduplicates by event id, and every dependent applies a sequence number at most once and never a stale
   one.
9. **Each hop is its own issuer's change** ([ADR-005](adr/ADR-005-non-transitive-relationships.md)). If Bank
   B has issued its own credential on the strength of C1 (by default it may not,
   [04 §14.6](04-credential-and-presentation.md#146-reliance-based-issuance-cap-non-transitivity)), Bank B
   runs its own change for its own credential. Propagation never traverses the graph on Bank B's behalf.

### A.3 What Phase 1A already provides

| Foundation | Where |
|---|---|
| Immutable, append-only block versions (`V1 → V2 → …`) with keyed claim fingerprints and a computed `changed_claim_names` / `material_change` | [02 §7.2–7.3](02-identity-blocks-and-reliance-graph.md#72-contents) |
| Re-verification of an existing customer: a `CDD_REFRESH` session appends a version to the existing block | `internal/domain/onboarding` |
| Immutable score results and decisions; a later decision supersedes, never edits | [10 §30.18–30.19](10-state-machines.md#3018-scoreresult) |
| Subject reservation, and the `DUPLICATE_KYC_CHANGE_SUSPECTED` classification that tells a change apart from a second onboarding | [02 §7.2](02-identity-blocks-and-reliance-graph.md#72-contents) "Subject reservation" |
| Transactional outbox, idempotent consumers, sweeps | [11 §31.3](11-events-audit-data-model-cache.md#313-transactional-outbox) |

## B. Model

### B.1 Lineage

```mermaid
flowchart LR
  subgraph A["Bank A (issuer tenant)"]
    V1[Block version V1] -->|next_version| V2[Block version V2] -->|next_version| V3[Block version V3]
    C1["C1 (lineage L, seq 1)"] -->|superseded_by| C2["C2 (L, seq 2)"] -->|superseded_by| C3["C3 (L, seq 3)"]
    V1 -.->|backs| C1
    V2 -.->|backs| C2
    V3 -.->|backs| C3
  end
```

| Lineage | Key | Order | Stored as |
|---|---|---|---|
| Block versions | `(block_id, version_no)` | `version_no` strictly increasing; `current_version_no` points at the latest | `identity_block_versions` (exists) |
| Credentials | `credential_lineage_id` + **`lineage_seq`** | `lineage_seq` strictly increasing within the lineage. A successor must carry `supersedes = predecessor` and the next `lineage_seq`, enforced by a unique `(lineage_id, lineage_seq)` and a `CHECK`. `superseded_by` is a projection, not a mutable column on a signed row | `credentials` (Phase 1B); **`lineage_seq` is added to PortableCredential v1** as a signed field, so a dependent can order credentials it receives |
| Changes | `(block_id, change_seq)` | `change_seq` strictly increasing per block; one open change per block | `kyc_changes` |
| Propagations | `(lineage_id, propagation_seq)` | One propagation per credential status event in the lineage | `change_propagations` |

### B.2 Dependency graph

```mermaid
flowchart LR
  C1["Credential C1 (Bank A)"] -->|presented in| T["Credential Transfer Session<br/>(holder-consented)"]
  T -->|basis of| L["Reliance Link (owned by Bank B)"]
  L -->|relier block| B["Bank B's Identity Block"]
  L -->|dependent state| D["Dependent record:<br/>applied_lineage_seq, applied_credential_digest"]
  R[["Platform router mapping<br/>(platform tenant)"]] -. lineage L ↔ link .- L
```

| Node / edge | Owner | Visible to |
|---|---|---|
| Identity Block, versions, credentials | Bank A | Bank A |
| Credential Transfer Session | Platform | Holder; Bank B (its own) |
| Reliance Link and its basis | Bank B | Bank B only |
| **Dependent record** (`dependent_states`): the lineage position Bank B has applied | Bank B | Bank B; the platform router, for tracking |
| Router mapping (lineage ↔ link) | Platform | Platform router and audited platform operations only; never Bank A |

### B.3 Data model (Phase 1B)

| Table | Tenant | Purpose |
|---|---|---|
| `kyc_changes` | Issuer | One change: source, change type, requested claim names, `change_seq`, the refresh session, the block version it produced, the credentials it re-issued; state per [§D](#d-kyc-change-state-machine) |
| `credentials` (+ `lineage_seq`, `supersedes_credential_id`) | Issuer | As [10 §30.13](10-state-machines.md#3013-credential), with the lineage sequence |
| `change_propagations` | Platform | One propagation per credential status event: class, `lineage_id`, from/to `lineage_seq`, `ack_due_at`; state per [§E](#e-change-propagation-state-machine) |
| `propagation_dependents` | Platform | Every dependent considered, eligible or not, with the eligibility decision and its reason. It answers "who was not told, and why" |
| `change_notifications` | Platform (projected into the relier's inbox) | One per eligible dependent; state per [§F](#f-change-notification-state-machine-per-dependent) |
| `dependent_states` | Relier | What the relier has applied per link: `applied_lineage_seq`, `applied_credential_digest`, `applied_at`, `last_notification_id` |
| `consents` (type `UPDATE_DELIVERY`) and `authorizations` | Holder / platform | The standing, holder-granted permission to deliver successors ([§G.3](#g3-retrieval-two-authorised-channels)) |

## C. Concurrent and Conflicting Requests

### C.1 Ordering rules

1. **Sequence numbers are the only order.** `version_no`, `lineage_seq`, `change_seq` and `propagation_seq`
   are assigned inside the transaction that creates the record, under the parent row's lock.
   `effective_at` (database time) is informational.
2. **A dependent applies a lineage position at most once, and never goes backwards.** An incoming
   `lineage_seq` greater than `applied_lineage_seq` is applied. Equal is an idempotent replay. Lower is
   stale: it is acknowledged as `SUPERSEDED_LOCALLY` and changes nothing.
3. **A newer propagation supersedes an older one that is not yet acknowledged**, per dependent: the older
   notification goes to `SUPERSEDED`. A dependent therefore moves straight to the latest credential.
4. **One open change per block**, enforced by a partial unique index. A second request while one is open is
   refused with `CHANGE_IN_PROGRESS` (409). New evidence joins the open change, or the institution waits.

### C.2 Routing a second onboarding of a known person

Phase 1A classifies the conflict ([02 §7.2](02-identity-blocks-and-reliance-graph.md#72-contents)). Phase
1B adds the routes. A historical decision is never replaced: the second session ends with its own decision,
and any change is a new record.

```
DUPLICATE_DETECTED (subject reservation refused)
  └─ EXISTING_IDENTITY_FOUND
       ├─ DUPLICATE_CONCURRENT_ONBOARDING    → MANUAL_REVIEW
       ├─ DUPLICATE_KYC_CHANGE_SUSPECTED     → MANUAL_REVIEW → reviewer confirms "same customer, changed details"
       │                                        → session REJECTED (ROUTED_TO_KYC_CHANGE); its verified documents
       │                                          seed a KYC change on the existing block (source ONBOARDING_REDIRECT)
       ├─ DUPLICATE_EXISTING_IDENTITY        → MANUAL_REVIEW → session REJECTED (ALREADY_ONBOARDED); the institution
       │                                          uses its existing block (reuse of its own identity)
       └─ DUPLICATE_PRIOR_RELATIONSHIP_ENDED
          or anything unclassified            → MANUAL_REVIEW
```

Automatic routing (no reviewer) for a suspected change is an institution policy option, **off by default**
(OD-22). A mismatch between a new document and an existing identity is also what a takeover attempt looks
like.

### C.3 Races

| Situation | Behaviour |
|---|---|
| Two change requests for one block | The second is refused (`CHANGE_IN_PROGRESS`), per [§C.1](#c1-ordering-rules) rule 4 |
| The customer changes the same field twice before Bank C acknowledges the first change | Change 2 produces C3 (seq 3). Bank C's change-1 notification goes to `SUPERSEDED`, and Bank C receives only the change-2 notification. Retrieving through the change-1 notice answers `409 NOTIFICATION_SUPERSEDED` with the newer notice id. Bank C moves from seq 1 to seq 3 without ever applying C2 |
| Bank C acknowledges seq 2 after already applying seq 3 through a re-presentation | Stale: recorded as `SUPERSEDED_LOCALLY`; `dependent_states` keeps seq 3 |
| Bank B is mid-transfer of C1 when C1 becomes `SUPERSEDED` | The transfer's re-checks at authorisation and release ([04 §15.7](04-credential-and-presentation.md#157-re-checks-at-authorization-and-release)) see status `SUPERSEDED` and fail closed. Before holder verification Bank B sees only the coarse `TRANSFER_FAILED` (no status oracle); after it, "superseded: present the current credential". The holder presents C2 in a new transfer |
| A new reuse onboarding at Bank D presents C1 after C2 exists | The verifier reports `SUPERSEDED` from the signed status list, and the reuse session does not accept it. The holder presents C2 |
| C1 is revoked while C2's issuance is pending | The revocation propagates at once as its own propagation (class `REVOCATION`). The later `REISSUED` propagation offers C2 |
| Propagation events are delivered twice (at-least-once) | The router deduplicates by `event_id`. `change_notifications` is unique on `(propagation_id, link_id)`. Acknowledgements are keyed by `(notification_id, lineage_seq)`. Nothing is applied twice |

## D. KYC Change State Machine

The flow is one logical state machine, split across **two records** so that the issuer never observes the
propagation half:

- the issuer's `kyc_changes`, from `CHANGE_DETECTED` to the hand-off at `NEW_CREDENTIAL_ISSUED`;
- the platform's `change_propagations`, from `IMPACT_ANALYSIS` to `PROPAGATION_COMPLETED`.

The `KYCIdentityChanged` event is the hand-off, committed in the same transaction as the successor
credential. States marked *added* are not in the requirement: a validation refusal and a change that
touches no credential need somewhere to end.

### D.1 States (issuer record, `kyc_changes`)

| State | Kind | Meaning |
|---|---|---|
| `CHANGE_DETECTED` | initial | A change is requested or detected |
| `CHANGE_VALIDATION_PENDING` | intermediate | Checking the change is allowed, and what evidence it needs |
| `CHANGE_REJECTED` *(added)* | terminal | Not allowed, withdrawn, or rate-limited; nothing changed |
| `REVERIFICATION_PENDING` | intermediate | A change-scoped `CDD_REFRESH` session is running |
| `REVERIFICATION_FAILED` | terminal | The session was rejected, expired or cancelled; the block is unchanged |
| `REVERIFICATION_COMPLETED` | intermediate | The session is VERIFIED |
| `IDENTITY_BLOCK_VERSION_CREATED` | intermediate | Version N+1 appended, with its changed claim names and material flag |
| `NO_REISSUANCE_REQUIRED` *(added)* | terminal | No credential carries a changed claim, so nothing propagates |
| `CREDENTIAL_REISSUANCE_PENDING` | intermediate | Issuance job(s) for successors are running |
| `CREDENTIAL_REISSUANCE_FAILED` | intermediate | A job failed; retryable by the issuer |
| `NEW_CREDENTIAL_ISSUED` | terminal (issuer side) | Successor issued, predecessor `SUPERSEDED`, `KYCIdentityChanged` emitted; handed to propagation |

```mermaid
stateDiagram-v2
  [*] --> CHANGE_DETECTED
  CHANGE_DETECTED --> CHANGE_VALIDATION_PENDING
  CHANGE_VALIDATION_PENDING --> REVERIFICATION_PENDING
  CHANGE_VALIDATION_PENDING --> CHANGE_REJECTED
  REVERIFICATION_PENDING --> REVERIFICATION_COMPLETED
  REVERIFICATION_PENDING --> REVERIFICATION_FAILED
  REVERIFICATION_COMPLETED --> IDENTITY_BLOCK_VERSION_CREATED
  IDENTITY_BLOCK_VERSION_CREATED --> CREDENTIAL_REISSUANCE_PENDING
  IDENTITY_BLOCK_VERSION_CREATED --> NO_REISSUANCE_REQUIRED
  CREDENTIAL_REISSUANCE_PENDING --> NEW_CREDENTIAL_ISSUED
  CREDENTIAL_REISSUANCE_PENDING --> CREDENTIAL_REISSUANCE_FAILED
  CREDENTIAL_REISSUANCE_FAILED --> CREDENTIAL_REISSUANCE_PENDING
  NEW_CREDENTIAL_ISSUED --> [*]: KYCIdentityChanged → IMPACT_ANALYSIS (platform)
```

### D.2 Transitions

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | CHANGE_DETECTED | Customer request through the institution; a CDD refresh that found differences; OVD `SOURCE_REVOKED`; a reviewer routing a suspected-change duplicate | INST / SYS:orchestrator / REVIEWER | Block `ACTIVE`; no open change on the block; source recorded | Insert change, `change_seq` = last + 1 under the block lock | KYCChangeDetected | KYC_CHANGE_DETECTED | CLIENT | IK / NAT(source ref) | Open change exists → 409 `CHANGE_IN_PROGRESS` |
| CHANGE_DETECTED | CHANGE_VALIDATION_PENDING | Validation starts | SYS:change | — | `STD` | KYCChangeValidationStarted | KYC_CHANGE_VALIDATION_STARTED | NONE | CMD | — |
| CHANGE_VALIDATION_PENDING | REVERIFICATION_PENDING | Valid | SYS:change | Change type allowed by institution policy; required evidence per claim named; rate limit | `STD` + create a `CDD_REFRESH` session scoped to the change (`change_id` on the session) | KYCChangeValidated | KYC_CHANGE_VALIDATED | NONE | CMD | — |
| CHANGE_VALIDATION_PENDING | CHANGE_REJECTED | Invalid, withdrawn, rate-limited | SYS:change / INST | Reason code | `STD` | KYCChangeRejected | KYC_CHANGE_REJECTED | NONE | CMD | — |
| REVERIFICATION_PENDING | REVERIFICATION_COMPLETED | Refresh session VERIFIED | SYS:change (consumes the session event) | The session is this change's | `STD` | KYCReverificationCompleted | KYC_REVERIFICATION_COMPLETED | WORKER | NAT(session_id) | — |
| REVERIFICATION_PENDING | REVERIFICATION_FAILED | Refresh session REJECTED / EXPIRED / CANCELLED | SYS:change | — | `STD`; the block and its credentials are untouched | KYCReverificationFailed | KYC_REVERIFICATION_FAILED | WORKER | NAT(session_id) | — |
| REVERIFICATION_COMPLETED | IDENTITY_BLOCK_VERSION_CREATED | Version appended | SYS:change (consumes IdentityBlockVersionAppended) | Version's `source_session_id` = the change's session | `STD` + record `version_no`, `changed_claim_names`, `material_change` | KYCBlockVersionCreated | KYC_BLOCK_VERSION_CREATED | WORKER | NAT(block_id, version_no) | — |
| IDENTITY_BLOCK_VERSION_CREATED | CREDENTIAL_REISSUANCE_PENDING | Some credential of the block carries a changed claim, or the change is material | SYS:change | [§D.3](#d3-material-and-non-material-changes) | `STD` + issuance job per affected lineage with `supersedes`; material: predecessors → `REVOKED(MATERIAL_CHANGE)` now | KYCReissuanceRequested | KYC_REISSUANCE_REQUESTED | NONE | CMD | — |
| IDENTITY_BLOCK_VERSION_CREATED | NO_REISSUANCE_REQUIRED | No credential affected | SYS:change | — | `STD` | KYCChangeCompleted | KYC_CHANGE_COMPLETED | NONE | CMD | — |
| CREDENTIAL_REISSUANCE_PENDING | NEW_CREDENTIAL_ISSUED | Every job `COMPLETED` | SYS:issuance | Each successor has the next `lineage_seq` | `STD` + non-material predecessors → `SUPERSEDED` in the same unit + **`KYCIdentityChanged`** to the outbox | KYCIdentityChanged | KYC_IDENTITY_CHANGED | NONE | CMD | — |
| CREDENTIAL_REISSUANCE_PENDING | CREDENTIAL_REISSUANCE_FAILED | A job `FAILED` after its retries | SYS:issuance | — | `STD`; non-material predecessors stay `ACTIVE` (still true, to `valid_until`); material ones are already revoked | KYCReissuanceFailed | KYC_REISSUANCE_FAILED | — | CMD | Issuer alert |
| CREDENTIAL_REISSUANCE_FAILED | CREDENTIAL_REISSUANCE_PENDING | Retry | INST / GOV | Cause cleared (agent up, key active) | `STD` + new job attempt | KYCReissuanceRequested | KYC_REISSUANCE_REQUESTED | CLIENT | IK | — |

### D.3 Material and non-material changes

This follows [02 §7.3](02-identity-blocks-and-reliance-graph.md#73-versioning-and-cdd-refresh) and
[04 §14.5](04-credential-and-presentation.md#145-immutability-and-re-issuance) unchanged.

- **Non-material** (for example address). C2 is issued with `supersedes = C1`, and C1 becomes `SUPERSEDED`
  when C2 exists. Until then, C1 stays `ACTIVE`, because it was and is a true statement of what was verified.
- **Material** (legal name, date of birth, the identity OVD revoked). C1 becomes `REVOKED(MATERIAL_CHANGE)`
  as soon as the version is appended. That revocation propagates at once. C2 is still issued with
  `supersedes = C1`, and its `REISSUED` propagation follows.
- Revoking for a material change is OD-21. The requirement's rule 10 is satisfied either way, because
  lineage and status are recorded separately.

## E. Change Propagation State Machine

Platform tenant, `change_propagations`. It starts from `KYCIdentityChanged` (class `REISSUED`) and also from
`CredentialRevoked` / `CredentialSuspended` / `CredentialReinstated` (classes `REVOCATION`, `SUSPENSION`,
`REINSTATEMENT`). This generalises the notice routing of
[02 §8.4](02-identity-blocks-and-reliance-graph.md#84-status-notice-routing) into tracked deliveries.

| State | Kind | Meaning |
|---|---|---|
| `IMPACT_ANALYSIS` | initial | Resolving the lineage's dependents through the router mapping |
| `DEPENDENCY_RESOLUTION_FAILED` | terminal | Resolution failed after its retries (mapping missing or inconsistent); operator alert; an operator re-run creates a new propagation (`run_no` + 1) |
| `DEPENDENCIES_IDENTIFIED` | intermediate | Every dependent considered and its eligibility recorded |
| `NOTIFICATION_PENDING` | intermediate | Notifications created for eligible dependents |
| `NOTIFICATION_FAILED` | terminal | Every notification failed to dispatch; operator alert |
| `NOTIFICATIONS_DISPATCHED` | intermediate | Every notification dispatched, failed or superseded, and at least one dispatched |
| `ACKNOWLEDGEMENT_TRACKING` | intermediate | Waiting for acknowledgements until `ack_due_at` |
| `ACKNOWLEDGEMENT_TIMEOUT` | terminal | The window closed with dependents unacknowledged; they are `EXPIRED` and reported as stale. Late acknowledgements are still recorded |
| `PROPAGATION_COMPLETED` | terminal | Every eligible dependent reached a final state (or there were none) |

```mermaid
stateDiagram-v2
  [*] --> IMPACT_ANALYSIS
  IMPACT_ANALYSIS --> DEPENDENCIES_IDENTIFIED
  IMPACT_ANALYSIS --> DEPENDENCY_RESOLUTION_FAILED
  DEPENDENCIES_IDENTIFIED --> NOTIFICATION_PENDING
  DEPENDENCIES_IDENTIFIED --> PROPAGATION_COMPLETED: no eligible dependents
  NOTIFICATION_PENDING --> NOTIFICATIONS_DISPATCHED
  NOTIFICATION_PENDING --> NOTIFICATION_FAILED
  NOTIFICATIONS_DISPATCHED --> ACKNOWLEDGEMENT_TRACKING
  ACKNOWLEDGEMENT_TRACKING --> PROPAGATION_COMPLETED
  ACKNOWLEDGEMENT_TRACKING --> ACKNOWLEDGEMENT_TIMEOUT
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | IMPACT_ANALYSIS | Router consumes the source event | SYS:router | Event from the issuer's outbox | Insert propagation; `propagation_seq` per lineage | ChangePropagationStarted | CHANGE_PROPAGATION_STARTED | WORKER | NAT(source event_id) | — |
| IMPACT_ANALYSIS | DEPENDENCIES_IDENTIFIED | Resolved | SYS:router | Router mapping for the lineage readable | `STD` + one `propagation_dependents` row per link, with eligibility ([§G.1](#g1-eligibility)); older unacknowledged notifications for the same lineage and link → `SUPERSEDED` | DependenciesIdentified | CHANGE_DEPENDENCIES_IDENTIFIED | WORKER(5) | CMD | → DEPENDENCY_RESOLUTION_FAILED after retries |
| IMPACT_ANALYSIS | DEPENDENCY_RESOLUTION_FAILED | Retries exhausted | SYS:router | — | `STD` + alert | ChangePropagationFailed | CHANGE_PROPAGATION_FAILED | — | CMD | Operator re-run |
| DEPENDENCIES_IDENTIFIED | NOTIFICATION_PENDING | ≥ 1 eligible | SYS:router | — | `STD` + insert `change_notifications` (PENDING) | ChangeNotificationsCreated | CHANGE_NOTIFICATIONS_CREATED | NONE | NAT(propagation_id, link_id) | — |
| DEPENDENCIES_IDENTIFIED | PROPAGATION_COMPLETED | None eligible | SYS:router | — | `STD` | ChangePropagationCompleted | CHANGE_PROPAGATION_COMPLETED | NONE | CMD | — |
| NOTIFICATION_PENDING | NOTIFICATIONS_DISPATCHED | No notification left PENDING or RETRY_PENDING, and ≥ 1 dispatched | SYS:router | — | `STD` | ChangeNotificationsDispatched | CHANGE_NOTIFICATIONS_DISPATCHED | NONE | CMD | — |
| NOTIFICATION_PENDING | NOTIFICATION_FAILED | Every notification FAILED | SYS:router | — | `STD` + alert | ChangePropagationFailed | CHANGE_PROPAGATION_FAILED | — | CMD | Operator re-run |
| NOTIFICATIONS_DISPATCHED | ACKNOWLEDGEMENT_TRACKING | Window opens | SYS:router | — | `STD` + `ack_due_at` = now + policy (default 7 days, OD-20) | AcknowledgementTrackingStarted | CHANGE_ACK_TRACKING_STARTED | NONE | CMD | — |
| ACKNOWLEDGEMENT_TRACKING | PROPAGATION_COMPLETED | Every notification final (ACKNOWLEDGED / FAILED / SUPERSEDED) | SYS:router | — | `STD` | ChangePropagationCompleted | CHANGE_PROPAGATION_COMPLETED | NONE | CMD | — |
| ACKNOWLEDGEMENT_TRACKING | ACKNOWLEDGEMENT_TIMEOUT | `now() > ack_due_at` with some unacknowledged | SYS:sweeper | — | `STD` + those notifications → EXPIRED | ChangePropagationTimedOut | CHANGE_PROPAGATION_TIMED_OUT | TIMER | CMD | Stale-dependent report; relier escalation per its policy |

## F. Change Notification State Machine (per dependent)

Platform tenant, `change_notifications`, projected into the relier's inbox. The requirement's delivery
states, plus `SUPERSEDED` for [§C.1](#c1-ordering-rules) rule 3.

| State | Kind | Meaning |
|---|---|---|
| `PENDING` | initial | Created; not yet in the relier's inbox |
| `RETRY_PENDING` | intermediate | Dispatch failed; retrying with backoff |
| `DISPATCHED` | intermediate | In the relier's inbox (Phase 1B pull), or pushed with a 2xx (Phase 2 webhooks) |
| `DELIVERED` | intermediate | The relier has fetched it |
| `ACKNOWLEDGED` | terminal | The relier confirmed an outcome: `APPLIED`, `SUPERSEDED_LOCALLY`, `STOPPED_RELIANCE` (revocation), `DECLINED_BY_POLICY` or `REJECTED_INVALID` (verification failed; raises an integrity alert) |
| `EXPIRED` | intermediate | The acknowledgement window closed; a late acknowledgement is still accepted |
| `FAILED` | terminal | Dispatch attempts exhausted (push), or the relier tenant ended |
| `SUPERSEDED` | terminal | A newer propagation for the same lineage reached this dependent first |

```mermaid
stateDiagram-v2
  [*] --> PENDING
  PENDING --> DISPATCHED
  PENDING --> RETRY_PENDING
  RETRY_PENDING --> RETRY_PENDING: next attempt failed
  RETRY_PENDING --> DISPATCHED
  RETRY_PENDING --> FAILED
  DISPATCHED --> DELIVERED
  DISPATCHED --> ACKNOWLEDGED
  DELIVERED --> ACKNOWLEDGED
  DISPATCHED --> EXPIRED
  DELIVERED --> EXPIRED
  EXPIRED --> ACKNOWLEDGED: late
  PENDING --> SUPERSEDED
  RETRY_PENDING --> SUPERSEDED
  DISPATCHED --> SUPERSEDED
  DELIVERED --> SUPERSEDED
  EXPIRED --> SUPERSEDED
```

| From | To | Trigger | Actor | Preconditions | DB effect | Domain event | Audit event | Retry | Idempotency | Failure handling |
|---|---|---|---|---|---|---|---|---|---|---|
| — | PENDING | Eligible dependent identified | SYS:router | [§G.1](#g1-eligibility) | Insert | ChangeNotificationCreated | CHANGE_NOTIFICATION_CREATED | NONE | NAT(propagation_id, link_id) | — |
| PENDING, RETRY_PENDING | DISPATCHED | Notice written to the relier inbox (same transaction) / push answered 2xx | SYS:router | Relier tenant ACTIVE | `STD` + inbox row (relier tenant) | ChangeNotificationDispatched | CHANGE_NOTIFICATION_DISPATCHED | WORKER | CMD | — |
| PENDING, RETRY_PENDING | RETRY_PENDING | Dispatch failed | SYS:router | — | `STD` + `available_at` = now + min(2^n s, 1 h) | ChangeNotificationRetryScheduled | CHANGE_NOTIFICATION_RETRY | WORKER | CMD | — |
| RETRY_PENDING | FAILED | Attempts exhausted, or relier tenant CLOSED | SYS:router | — | `STD` + alert | ChangeNotificationFailed | CHANGE_NOTIFICATION_FAILED | — | CMD | Listed in the stale report |
| DISPATCHED | DELIVERED | First fetch by the relier | RP | Audience = relier; link owned | `STD` | ChangeNotificationDelivered | CHANGE_NOTIFICATION_DELIVERED | NONE | NAT(notification_id) | — |
| DISPATCHED, DELIVERED, EXPIRED | ACKNOWLEDGED | Relier acknowledges | RP | `lineage_seq` in the acknowledgement ≥ the notice's; outcome code; for `APPLIED`, the credential digest matches the lineage position | `STD` + `dependent_states` upserted with sequence comparison ([§C.1](#c1-ordering-rules) rule 2) | ChangeNotificationAcknowledged | CHANGE_NOTIFICATION_ACKNOWLEDGED | CLIENT | IK + NAT(notification_id, lineage_seq) | Stale sequence → recorded `SUPERSEDED_LOCALLY` |
| DISPATCHED, DELIVERED | EXPIRED | Window elapsed | SYS:sweeper | — | `STD` | ChangeNotificationExpired | CHANGE_NOTIFICATION_EXPIRED | TIMER | CMD | — |
| PENDING, RETRY_PENDING, DISPATCHED, DELIVERED, EXPIRED | SUPERSEDED | A newer propagation for the lineage reached this link | SYS:router | Not acknowledged | `STD` | ChangeNotificationSuperseded | CHANGE_NOTIFICATION_SUPERSEDED | NONE | CMD | — |

## G. Propagation in Detail

### G.1 Eligibility

A dependent is a reliance link whose basis is the changed lineage. It receives a notification only if
**all** of these hold, and each refusal is recorded with its reason in `propagation_dependents`:

| Condition | Reason code when not met |
|---|---|
| Link `ACTIVE`, or `SUSPENDED` / `EXPIRED` for status classes (revocation, suspension) | `LINK_NOT_ELIGIBLE` |
| Relier institution `ACTIVE` with `can_rely` | `RELIER_NOT_ACTIVE` |
| The link's latest basis consent is not `WITHDRAWN`, and its purpose covers ongoing reliance | `CONSENT_NOT_CURRENT` |
| For `REISSUED`: at least one changed claim name is in the relier's disclosed scope | `NO_CHANGE_IN_SCOPE` |
| The relier's policy subscribes to the class (status classes are always sent: a relier may not opt out of revocations) | `NOT_SUBSCRIBED` |

A relier with no link to the lineage is never considered: an institution merely being connected to the
network, or to Bank A, gets nothing.

### G.2 Notice content (minimal)

```json
{
  "notification_id": "cn_…",
  "link_id": "rl_…",
  "class": "REISSUED",
  "lineage_ref": "lr_…",
  "from_lineage_seq": 1,
  "to_lineage_seq": 2,
  "predecessor_status": "SUPERSEDED",
  "changed_claims_in_scope": ["address"],
  "successor_retrievable": true,
  "effective_at": "2027-…Z",
  "ack_due_at": "2027-…Z"
}
```

- **No claim values, and no other institution's identity.**
- `lineage_ref` is a relier-scoped handle, not the issuer's lineage id: two reliers cannot correlate
  their notices.
- `changed_claims_in_scope` lists names only, intersected with what this relier was disclosed.

### G.3 Retrieval: two authorised channels

1. **Standing update authorisation (holder opt-in).**
   - When the holder consents to a transfer, they may also grant `UPDATE_DELIVERY` for the same relier,
     purpose and claim scope, with an expiry. It is off unless the holder chooses it (OD-19).
   - With it, `POST /api/v1/change-notifications/{id}/retrieve` creates a Delivery
     ([10 §30.17](10-state-machines.md#3017-delivery)) of C2's disclosure for exactly that scope.
   - Every release re-check applies: link `ACTIVE`; consent `GRANTED`, unexpired and in scope; C2 `ACTIVE`
     with a fresh status list; the signing key not compromised at C2's receipt position; the notification
     not `SUPERSEDED`.
2. **Holder re-presentation (default).** Without a standing authorisation, retrieval answers
   `403 UPDATE_CONSENT_REQUIRED`. The relier asks the customer to present the current credential through a
   normal transfer session, and the notice is acknowledged when that completes.

Either way, the relier **verifies before it applies**. Its verifier module
([ADR-008](adr/ADR-008-bank-a-signs-bank-b-verifies.md)) checks:

- Bank A's signature against the key in the trust-registry snapshot, the issuance receipt, and the status
  list;
- **lineage continuity**: C2's `credential_lineage_id` is C1's; its `supersedes` is the C1 the relier holds;
  and its `lineage_seq` is greater.

A credential that fails any check is not applied. The relier acknowledges `REJECTED_INVALID`, which raises
an integrity alert.

### G.4 Applying the update at the relier

The relier's dependent state is its own history. It applies C2 as a change to **its own** Identity Block: a
relier-side KYC change with source `UPSTREAM_CREDENTIAL_UPDATE`, under its own policy (automatic for
non-material changes, or reviewed). That appends its own block version. Nothing in the relier's earlier
versions or decisions is edited. It then acknowledges `APPLIED`, and `dependent_states` records the new
lineage position.

### G.5 Durability, idempotency and retries

- **Durability.** The successor credential, the predecessor's status change and `KYCIdentityChanged` commit
  in one transaction with its outbox row. A committed change cannot lose its propagation.
- **Consumers.** The router consumes at least once and deduplicates by `event_id`. Handler failures back off
  and dead-letter after 20 attempts, which moves the propagation to `DEPENDENCY_RESOLUTION_FAILED`.
- **Idempotency.** Notifications are unique per `(propagation_id, link_id)`. Acknowledgements are keyed by
  `(notification_id, lineage_seq)` and the Idempotency-Key. Deliveries are keyed by
  `(authorization_id, lineage_seq)`. Dependent state only moves forward by sequence. A duplicate event can
  therefore never update a dependent twice, or backwards.
- **Offline dependents.** Phase 1B delivery is pull. A relier that is offline simply does not fetch.
  Notices wait in its inbox in `DISPATCHED`, in sequence order. On return it fetches, and anything
  superseded meanwhile is already marked. Unacknowledged notices expire at `ack_due_at` and appear in the
  stale report. Push with retries (`RETRY_PENDING`) is Phase 2, with webhooks.

## H. Answers to the Required Questions

| Question | Answer | Who may ask |
|---|---|---|
| What dependent systems currently rely on credential C1? | Links whose basis is C1's lineage, and whose `dependent_states.applied_lineage_seq` equals C1's `lineage_seq` | The relier for its own links. The platform, through an audited operations report (`trustctl`), never a tenant API: a relationship-enumeration endpoint is forbidden ([12 §34.3](12-api-contract.md#343-forbidden-endpoints)). Not Bank A (issuer blindness) |
| What institutions have been authorised to receive updates? | Links with a current `UPDATE_DELIVERY` consent and authorisation, and eligible per [§G.1](#g1-eligibility) | As above |
| Which dependencies have acknowledged the latest credential version? | Notifications `ACKNOWLEDGED` with `to_lineage_seq` = the lineage's latest; equivalently `dependent_states` at the latest sequence | As above |
| Which systems are still operating on stale credential C1? | `dependent_states.applied_lineage_seq` < the lineage's latest ACTIVE sequence. The stale report adds each one's notification state and age | As above; each relier also sees its own stale links in its inbox |
| What happens if propagation fails? | The source change is already durable. Consumer retries back off and dead-letter; resolution failure moves to `DEPENDENCY_RESOLUTION_FAILED`; dispatch failure moves the notification to `RETRY_PENDING` then `FAILED`. Each raises an alert, and an operator re-run creates a new propagation run that skips dependents already acknowledged | Platform operations |
| What if the customer changes the same field twice before Bank C acknowledges the first update? | The second change produces C3. Bank C's first notification is `SUPERSEDED`, and Bank C goes from seq 1 straight to seq 3 ([§C.3](#c3-races)) | — |
| What if Bank B is offline? | Nothing is lost: notices wait in its inbox until it returns, then expire at `ack_due_at` if unacknowledged and are reported as stale. Push retries are Phase 2 | — |
| What if Bank B tries to present or consume an already-superseded credential? | The verifier reports `SUPERSEDED` from the signed status list, so a new reuse is refused, and an in-flight transfer fails closed at its re-check. The holder presents C2. Bank B learns the status only after holder verification | — |
| What if a credential is revoked rather than superseded? | A `REVOCATION` propagation: no successor, and no retrieval. Status notices cannot be opted out of. The relier's link goes `SUSPENDED` per its policy ([02 §8.4](02-identity-blocks-and-reliance-graph.md#84-status-notice-routing)), and the relier acknowledges `STOPPED_RELIANCE` | — |

## I. Rule Traceability

| # | Rule (abridged) | Where |
|---|---|---|
| 1–3 | Block versions, credentials, score results and decisions immutable | [§A.2](#a2-principles) 1; append-only tables and triggers ([11 §33](11-events-audit-data-model-cache.md#33-database-model)) |
| 4 | A change creates a new block version | [§D.2](#d2-transitions), REVERIFICATION_COMPLETED → IDENTITY_BLOCK_VERSION_CREATED |
| 5 | A change touching credential claims creates a new credential | [§D.2](#d2-transitions), CREDENTIAL_REISSUANCE_PENDING |
| 6–7 | Bank A signs C2; Bank B verifies with Bank A's key | Issuance job and signing agent ([ADR-018](adr/ADR-018-institution-signing-agent-custody.md)); verifier and lineage continuity ([§G.3](#g3-retrieval-two-authorised-channels)) |
| 8 | No signed credential mutated | [ADR-015](adr/ADR-015-immutable-historical-credentials.md); status is an event projection |
| 9 | No "reversed" decision because a newer credential exists | [§A.2](#a2-principles) 1–2; [§C.2](#c2-routing-a-second-onboarding-of-a-known-person) |
| 10 | `SUPERSEDED` ≠ `REVOKED` | [§A.2](#a2-principles) 4; [§D.3](#d3-material-and-non-material-changes) |
| 11–12 | Explicit credential and block lineage | [§B.1](#b1-lineage) |
| 13 | Dependents from explicit relationship records | Reliance links and the router mapping ([§B.2](#b2-dependency-graph)) |
| 14–16 | Connection is not permission; governed by status, consent, purpose, scope, policy; no broadcast | [§G.1](#g1-eligibility) |
| 17 | Minimal notice, then authorised retrieval | [§G.2](#g2-notice-content-minimal), [§G.3](#g3-retrieval-two-authorised-channels) |
| 18–19 | Durable, retryable; outbox | [§G.5](#g5-durability-idempotency-and-retries) |
| 20–21 | Per-dependent tracking with the listed states | [§F](#f-change-notification-state-machine-per-dependent) |
| 22 | Idempotent propagation | [§G.5](#g5-durability-idempotency-and-retries) |
| 23 | Conflict when a dependent processed a different version | [§C.1](#c1-ordering-rules) rule 2, [§C.3](#c3-races) |
| 24 | Change during another institution's onboarding or reuse | [§C.3](#c3-races) |
| 25 | Version ordering; stale updates never overwrite newer | [§C.1](#c1-ordering-rules) |

## J. Events, API, Tests

**Events** (payloads PII-free: ids, sequence numbers, class, claim *names*):

- Issuer tenant:
  - `KYCChangeDetected`, `KYCChangeValidationStarted`, `KYCChangeValidated`, `KYCChangeRejected`
  - `KYCReverificationCompleted`, `KYCReverificationFailed`, `KYCBlockVersionCreated`
  - `KYCReissuanceRequested`, `KYCReissuanceFailed`, `KYCChangeCompleted`, **`KYCIdentityChanged`**
- Platform tenant:
  - `ChangePropagationStarted`, `DependenciesIdentified`, `ChangeNotificationsCreated`,
    `ChangeNotificationsDispatched`, `AcknowledgementTrackingStarted`
  - `ChangePropagationCompleted`, `ChangePropagationFailed`, `ChangePropagationTimedOut`
  - `ChangeNotification{Created, Dispatched, RetryScheduled, Failed, Delivered, Acknowledged, Expired, Superseded}`

`KYCIdentityChanged` carries `lineage_id`, `from_credential_id`, `to_credential_id`, `from_lineage_seq`,
`to_lineage_seq`, `class`, `material_change` and `changed_claim_names`. It never carries a value.

**API** (Phase 1B; every route goes through the route table, authorisation and Idempotency-Key, and joins
the BOLA suite):

| Route | Who | Notes |
|---|---|---|
| `POST /api/v1/identity-blocks/{block_id}/changes` | Issuer (`onboarding`) | Start a change: type, claim names, evidence references |
| `GET /api/v1/identity-blocks/{block_id}/changes/{change_id}` | Issuer | Issuer-side states only; ends at "handed to propagation" |
| `GET /api/v1/change-notifications` | Relier (`relier`) | Its inbox, in sequence order |
| `GET /api/v1/change-notifications/{id}` | Relier | First fetch moves the notification to `DELIVERED` |
| `POST /api/v1/change-notifications/{id}/retrieve` | Relier | Standing-authorisation delivery ([§G.3](#g3-retrieval-two-authorised-channels)) |
| `POST /api/v1/change-notifications/{id}/acknowledge` | Relier | Outcome and `lineage_seq` |

There is **no** endpoint that lists an issuer's dependents.

**Tests (T-KC).**

| Test | What it proves |
|---|---|
| T-KC-01 | A change appends V2 and issues C2; C1, V1 and every earlier decision are byte-identical before and after |
| T-KC-02 | C2 has `supersedes = C1` and `lineage_seq = 2`; a successor with a skipped or reused sequence is refused by the database |
| T-KC-03 | Material change: C1 `REVOKED(MATERIAL_CHANGE)` at once; C2 issued later with `supersedes = C1` |
| T-KC-04 | Only eligible dependents are notified; each ineligible one is recorded with its reason; an unconnected institution gets nothing |
| T-KC-05 | A notice carries no claim value, and `changed_claims_in_scope` never exceeds the relier's disclosed scope |
| T-KC-06 | Retrieval without `UPDATE_DELIVERY` → 403; with it, every release re-check runs |
| T-KC-07 | A relier rejects a C2 whose `supersedes` or lineage does not match the C1 it holds |
| T-KC-08 | Duplicate events and duplicate acknowledgements change nothing |
| T-KC-09 | Two changes before an acknowledgement: the older notification is `SUPERSEDED`, and the dependent lands on seq 3 |
| T-KC-10 | A stale acknowledgement never lowers `applied_lineage_seq` |
| T-KC-11 | Offline relier: notices wait, expire at `ack_due_at`, and appear in the stale report; a late acknowledgement is accepted |
| T-KC-12 | A transfer of C1 in flight when C1 becomes `SUPERSEDED` fails closed with no status oracle |
| T-KC-13 | Revocation propagates with no retrieval, cannot be opted out of, and moves the relier's link to `SUSPENDED` per its policy |
| T-KC-14 | Bank A can observe nothing of the propagation: no route, event or audit record in its tenant names or counts a dependent |
| T-KC-15 | A crash between committing C2 and the router consuming the event loses nothing |
| T-KC-16 | A second open change on one block is refused |
| T-KC-17 | A suspected-change duplicate onboarding, routed by a reviewer, ends in its own REJECTED decision and a change on the existing block |

## K. Open Decisions

Added to [16 §47](16-phase-boundaries-and-roadmap.md#47-open-decisions): OD-18 to OD-22.
