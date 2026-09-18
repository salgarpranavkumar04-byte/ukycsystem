# uKYC Phase 1 — Events, Audit, Data Model and Cache

> **Status:** Accepted 2026-09-16 — implementation baseline. Kernel pieces in Phase 1A; transfer/trust tables in Phase 1B. See [README](README.md).
> Related: [ADR-011](adr/ADR-011-postgresql-authoritative-state.md), [ADR-012](adr/ADR-012-valkey-default-redis-compatible-abstraction.md),
> [ADR-025](adr/ADR-025-static-fsm-tables-and-transactional-audit.md).

## 31. Event Model

### 31.1 Domain Event Envelope

Superset of the baseline `DomainEvent`. Written in the same transaction as the state change ([10 §30.0](10-state-machines.md#300-kernel-rules-and-legend)).

| Field | Baseline | Notes |
|---|---|---|
| `event_id` | ✔ | UUIDv7 |
| `aggregate_type`, `aggregate_id` | ✔ | — |
| `event_type` | ✔ | PascalCase names from [10 §30](10-state-machines.md#30-full-transition-tables) |
| `event_schema_version` | — | Per event type; additive changes bump the minor, breaking changes use a new type |
| `aggregate_version` | ✔ | Version after transition |
| `occurred_at` | ✔ | PostgreSQL `now()` |
| `tenant_id`, `institution_id` | — | Owner of the aggregate |
| `actor_type`, `actor_id` | ✔ | Pseudonymous principal id; holder sessions as `holder_session:<hash prefix>` |
| `correlation_id` | ✔ | Spans a business flow (session, transfer) |
| `causation_id` | — | `command_id` that caused the event (idempotency) |
| `request_id` | ✔ | API request, when applicable |
| `payload` | — | PII-free JSON: ids, enums, reason codes, versions only |
| `payload_hash` | ✔ | `HMAC-SHA-256(event_hmac_key_v, JCS(payload))` + `hmac_key_version` (keyed, so it cannot be brute-forced; [00 H1](00-baseline-critique.md#b-high-findings)) |

### 31.2 Payload Rules

- **Allowed:** identifiers, state names, enum values, reason codes, version strings, counts, digests of high-entropy artefacts (signed credential bytes, receipts).
- **Forbidden:** claim values, names, dates of birth, document numbers (even masked), addresses, phone numbers, email, images, frames, templates, embeddings, similarity or liveness values, free text.
- **Enforcement:**
  - Each event type has a JSON Schema with `additionalProperties: false`, validated at write time with `santhosh-tekuri/jsonschema` (tech stack).
  - A CI lint fails if any event, audit or log schema declares a property matching the PII denylist: `name`, `dob`, `birth`, `phone`, `mobile`, `email`, `address`, `pan`, `aadhaar`, `passport`, `document_number`, `template`, `embedding`, `image`, `frame`, `similarity`, `distance`, `score_value`.

### 31.3 Transactional Outbox

| Aspect | Design |
|---|---|
| Table | `outbox(id, event_id, topic, tenant_id, available_at, attempts, locked_until, published_at)` |
| Write | Same transaction as the domain event |
| Dispatch | In-process workers poll `WHERE published_at IS NULL AND available_at <= now() ORDER BY id FOR UPDATE SKIP LOCKED LIMIT n` |
| Semantics | At-least-once; every consumer is idempotent by `event_id` (processed-events table per consumer) |
| Backoff | `available_at = now() + min(2^attempts s, 1 h)`; after 20 attempts → dead-letter table + alert |
| Broker | **None in Phase 1** (PostgreSQL outbox only). Valkey Streams is a Phase 3 option for ML async work; Kafka is not introduced (tech stack non-goal). |

Consumers: orchestrator, check workers, issuance worker, status-list publisher, delivery worker, reliance
router, audit checkpointer, sweepers (timer-driven, not outbox).

### 31.4 Event Catalogue

Grouped by aggregate. Emitting transitions are in [10 §30](10-state-machines.md#30-full-transition-tables).

| Aggregate | Events | Main consumers |
|---|---|---|
| Institution | InstitutionRegistered, InstitutionVerificationStarted, InstitutionActivated, InstitutionRejected, InstitutionSuspended, InstitutionReinstated, InstitutionRevoked | Trust projection, issuance guard, notices |
| Signing Key | SigningKeyRegistered, SigningKeyActivated, SigningKeyRejected, SigningKeyRetiring, SigningKeyRetired, SigningKeyRevoked | Agents (reload), issuance, router (compromise notices) |
| Trust Registry | RegistryEntryProposed, RegistryEntryAppended, RegistryEntryAbandoned, RegistryCheckpointed | Snapshot providers |
| Verification Session | VerificationSessionCreated, VerificationStageStarted, VerificationStageCompleted, VerificationHardGateFailed, VerificationScoringStarted, VerificationManualReviewOpened, VerificationRescoreRequested, VerificationSessionVerified, VerificationSessionRejected, VerificationSessionExpired, VerificationSessionCancelled | Orchestrator, issuance, reuse link creation |
| Verification Check | VerificationCheckRequested, VerificationCheckStarted, VerificationCheckCompleted, VerificationCheckErrored, VerificationCheckTimedOut, VerificationCheckCancelled | Workers, orchestrator |
| Evidence | EvidenceRecorded, EvidenceConsumed, EvidenceSuperseded, EvidenceExpired, EvidenceInvalidated | Orchestrator, review tasks |
| OVD / Raw material | OvdReceived, OvdVerificationStarted, OvdVerified, OvdRejected, OvdInconclusive, OvdDiscarded, OvdExpired, OvdSourceRevoked, OvdSuperseded; RawMaterialStaged, RawMaterialRetained, RawMaterialHoldPlaced, RawMaterialHoldReleased, RawMaterialPurgeScheduled, RawMaterialPurged | Orchestrator, CDD tasks, purge worker |
| Identity Block | IdentityBlockProvisioned, IdentityBlockActivated, IdentityBlockVersionAppended, IdentityBlockDiscarded, IdentityBlockSuspended, IdentityBlockReinstated, IdentityBlockClosed, IdentityBlockRevoked, IdentityBlockArchived, IdentityBlockPurged | Cascades (credentials, references, links) |
| Holder Biometric Reference | HolderReferenceEnrolled, HolderReferenceActivated, HolderReferenceSuspended, HolderReferenceReinstated, HolderReferenceExpired, HolderReferenceRevoked, HolderReferenceDestroyed | Credential cascade |
| Reliance Link | RelianceLinkCreated, RelianceLinkBasisAppended, RelianceLinkRenewed, RelianceLinkSuspended, RelianceLinkReinstated, RelianceLinkRevoked, RelianceLinkExpired, RelianceLinkRetentionOnly, RelianceLinkClosed | Router mapping |
| KYC change and propagation (Phase 1B) | KYCChangeDetected … **KYCIdentityChanged**; ChangePropagationStarted … ChangePropagationCompleted; ChangeNotification{Created, Dispatched, RetryScheduled, Failed, Delivered, Acknowledged, Expired, Superseded} ([18 §J](18-kyc-change-propagation.md#j-events-api-tests)) | Platform router, relier inbox |
| Issuance / Credential | IssuanceRequested, IssuancePayloadAssembled, IssuanceSignatureRequested, CredentialSigned, IssuanceFailed, IssuanceCancelled, CredentialIssued, CredentialSuspended, CredentialReinstated, CredentialRevoked, CredentialSuperseded, CredentialExpired, CredentialPresented | Status-list publisher, router, reconciliation |
| Transfer | TransferRequested, TransferHolderEngaged, TransferCredentialSelected, SignatureVerificationCompleted, TransferCredentialValidated, HolderVerificationChallengeIssued, HolderVerificationRetry, LivenessCompleted, HolderMatchCompleted, HolderVerified, TransferPreDisclosureAccepted, TransferAuthorized, TransferDelivered, TransferRejected, TransferInconclusive, TransferCancelled, TransferExpired, TransferAuthorizationRevoked, TransferDeliveryExpired | Delivery, throttles, RP projection |
| Consent / Authorization / Delivery | ConsentRequested, ConsentCaptured, ConsentGranted, ConsentDenied, ConsentConsumed, ConsentWithdrawn, ConsentRevoked, ConsentExpired; AuthorizationIssued, AuthorizationExercised, AuthorizationExpired, AuthorizationInvalidated; DeliveryAvailable, DeliveryMaterialized, DeliveryExpired, DeliveryRevoked | Delivery, router, notices |
| Scoring / Decision | ScoreGenerated, ScoreNotComputed, ScoreErrored, ScoreSuperseded, DecisionRecorded, DecisionSuperseded | Orchestrator |
| Audit / Tokens | AuditCheckpointIssued, AuditCheckpointAcknowledged; TokenIssued, TokenRedeemed, TokenExpired, TokenRevoked | Institutions, sweepers |

**Baseline event mapping.**

| Baseline name | Phase 1 name |
|---|---|
| VerificationSessionCreated, VerificationCheckStarted / Completed | Same |
| OVDVerified | OvdVerified |
| OVDSigned | *Removed*: no bank OVD signature ([03 §12.1](03-verification-ovd-evidence.md#121-two-aggregates)) |
| IdentityBlockActivated | Same |
| IdentityBlockLinkActivated / Suspended / Revoked | RelianceLinkCreated / Suspended / Revoked |
| CredentialIssued / Signed / Revoked, CredentialPresented | Same (Signed = `CredentialSigned` on the issuance job) |
| ConsentGranted / Revoked | Same, plus Captured, Consumed, Withdrawn, Denied, Expired |
| LivenessCompleted, HolderMatchCompleted, SignatureVerificationCompleted | Same |
| TransferAuthorized / Delivered / Rejected | Same |
| SigningKeyRotated | SigningKeyActivated + SigningKeyRetiring (rotation is two key transitions) |
| SigningKeyRevoked | Same |

### 31.5 Notices (Cross-Tenant Derived Messages)

Institutions never read other tenants' events. The router and publisher derive **notices** into the
receiving tenant:

| Notice | Recipient | Source event(s) |
|---|---|---|
| `UPSTREAM_CREDENTIAL_REVOKED` / `_SUSPENDED` / `_REINSTATED` / `_SUPERSEDED` | Reliers of the lineage | Credential* |
| `ISSUER_KEY_COMPROMISE_NOTICE` | Reliers of affected lineages | SigningKeyRevoked(COMPROMISED) |
| `CONSENT_WITHDRAWN` | Recipient | ConsentWithdrawn |
| `HOLDER_VERIFICATION_LOCK` | Issuer (for holder contact, no RP identity) | Lineage throttle |
| `KEY_REGISTRATION_UNDER_YOUR_ID` | Institution | SigningKeyRegistered / Activated for its id |

Stored in `institution_notices(tenant_id, notice_id, notice_type, subject_ref, reason_class, created_at, acknowledged_at)`
and pulled via API (webhooks are Phase 2).

## 32. Audit Model

### 32.1 Audit Record vs Domain Event

| | Domain event | Audit record |
|---|---|---|
| Purpose | Drive consumers; state history | Tamper-evident accountability |
| Covers | State changes | State changes **plus** security-relevant reads, denials, decrypts, exports, configuration loads |
| Visibility | Internal | Owning tenant (and platform) |
| Integrity | Transactional | Hash-chained per tenant + signed checkpoints |

### 32.2 Audit Record

| Field | Notes |
|---|---|
| `tenant_id`, `seq` | PK; gapless per tenant |
| `audit_id` | UUIDv7 |
| `event_id` | Nullable (reads, denials, decrypts have no domain event) |
| `audit_type` | UPPER_SNAKE (for example `TRANSFER_AUTHORIZED`, `DEK_UNWRAPPED`, `AUTHZ_DENIED`) |
| `actor_type`, `actor_id` | Pseudonymous |
| `target_type`, `target_id` | — |
| `outcome` | `SUCCESS` \| `DENIED` \| `FAILED` |
| `reason_codes[]` | — |
| `policy_version`, `model_versions[]`, `thresholds_version` | When relevant (roadmap cross-cutting checklist: versions on every audit record) |
| `request_id`, `correlation_id` | — |
| `occurred_at` | PostgreSQL `now()` |
| `payload_hmac`, `audit_key_version` | `HMAC-SHA-256(audit_key_v, JCS(payload))`; the payload itself is **not** stored in the audit table |
| `prev_hash` | `record_hash` of `seq - 1` |
| `record_hash` | `SHA-256(prev_hash ‖ u64be(seq) ‖ JCS(core fields including payload_hmac))` |

The chain covers the HMAC output, so anyone holding the rows can verify integrity without the HMAC key.

### 32.3 Chains and Views

- **One chain per tenant** plus the **platform chain**.
- A cross-tenant flow writes records into each involved tenant's chain with **only that tenant's view**:

| Flow step | Issuer (Bank A) chain | Relier (Bank B) chain | Platform chain |
|---|---|---|---|
| Share code issued | `SHARE_CODE_ISSUED` | — | `TOKEN_ISSUED` |
| Share code redeemed | `SHARE_CODE_REDEEMED` (no RP identity) | — | `TRANSFER_CREDENTIAL_SELECTED` (full) |
| Holder reference unwrapped for match | `DEK_UNWRAPPED(purpose=HOLDER_MATCH)` (no RP identity) | — | `DEK_UNWRAPPED` (full, with transfer id) |
| Holder verified | — | `HOLDER_VERIFIED` | `HOLDER_VERIFIED` |
| Disclosures unwrapped | `DEK_UNWRAPPED(purpose=MATERIALIZATION)` (no RP identity) | — | full |
| Delivered | — | `TRANSFER_DELIVERED`, `DELIVERY_MATERIALIZED` | full |
| Link created | — | `RELIANCE_LINK_CREATED` | `RELIANCE_LINK_CREATED` |

**Accepted residual.** Bank A can observe *that* its reference and disclosures were unwrapped (needed
for its own accountability), and approximately when. It cannot learn who relied. Timing correlation with
its own share-code issuance is inherent while the issuer channel issues share codes. Holder-side share
codes from a holder wallet (Phase 2+) remove even that.

### 32.4 Checkpoints

- Per tenant, every 1000 records or 5 minutes: `{tenant_id, checkpoint_seq, last_seq, head_hash, issued_at}`,
  signed by `registry_ops` (context `ukyc/audit-checkpoint/v1`).
- Institutions download and **acknowledge** checkpoints ([10 §30.20](10-state-machines.md#3020-audit-record-and-checkpoint)).
  A later rewrite of history before an acknowledged checkpoint is detectable.
- Verification: `trustctl audit verify --tenant <id> --from <checkpoint>` recomputes the chain and checks signatures.

### 32.5 Append-Only Enforcement

| Control | Mechanism |
|---|---|
| Roles | DDL owned by `ukyc_migrator`; runtime `ukyc_app` has `INSERT, SELECT` only on append-only tables |
| Triggers | `BEFORE UPDATE OR DELETE OR TRUNCATE` on append-only tables raise an exception, even for the owner (owner bypass needs explicit trigger disable, which is itself audited via `pgaudit` in Phase 2) |
| Append-only tables | `audit_records`, `audit_checkpoints`, `domain_events`, `trust_registry_entries`, `trust_registry_checkpoints`, `credential_status_events`, `evidence` (core columns), `evidence_status_events`, `identity_block_versions`, `reliance_link_basis`, `reliance_link_events`, `decisions`, `score_results` (core columns) |
| Immutable columns on mutable tables | `credentials.signed_bytes`, `signature`, `receipt` enforced by trigger |
| Partitioning | Monthly partitions for `audit_records`, `domain_events`, `outbox` (Phase 2 when volume justifies); archival exports signed |

### 32.6 What Is Audited

| Category | Examples |
|---|---|
| All FSM transitions | Every row in [10 §30](10-state-machines.md#30-full-transition-tables) |
| Authentication | Failed API key, invalid holder session (aggregated per minute per principal or source) |
| Authorization denials | `AUTHZ_DENIED` with action and resource type (aggregated) |
| Key and crypto | `DEK_UNWRAPPED`, `KEK_ROTATED`, `KEK_DESTROYED`, `DECRYPTION_FAILED` |
| Trust | Registry proposals, appends, checkpoints, snapshot rollback detections |
| Data access | `CDD_REVIEW` claim reads, delivery retrievals, audit exports |
| Configuration | Policy version and digest loaded; thresholds version loaded; provider class config |
| Integrity alerts | Response-signature failures, reconciliation mismatches, late results discarded |
| Incident process | `KEY_COMPROMISE_DECLARED`, `KEY_ROTATED_EMERGENCY`, `COMPROMISE_IMPACT_ASSESSED`, `RELIER_NOTIFIED`, `KEY_COMPROMISE_WINDOW_REVISED`, `INCIDENT_CLOSED` ([06 Key Compromise Procedure](06-signatures-trust-registry-keys.md#key-compromise-procedure)) |
| Retention | Legal hold, purge |

### 32.7 Relation to Phase 0 `AuditEvent`

Phase 0 `AuditEvent{id, session_id?, event_type, payload_hash, created_at}` becomes the external
read model of `audit_records`. Corrections are listed in [12 §34](12-api-contract.md#34-api-contract):
tenant, seq, actor, target, outcome, versions, chain fields, and 3.1-style nullability.

## 33. Database Model

### 33.1 Conventions

- UUIDv7 primary keys; external prefixed ids stored in an `external_id` column or derived.
- `tenant_id NOT NULL` on every tenant-owned table; every index that serves an API query leads with `tenant_id`.
- Aggregates have `state text NOT NULL CHECK (state IN (…generated…))` and `version int NOT NULL`.
- `created_at`, `updated_at timestamptz NOT NULL DEFAULT now()`.
- Ciphertext columns are `jsonb` envelopes ([07 §22.4](07-encryption.md#224-envelope-format)); **no plaintext PII columns** anywhere.
- Canonical signed bodies are `bytea` (exact JCS bytes) plus a parsed `jsonb` read copy.
- Migrations: `golang-migrate`, split into Phase 1A and 1B migration sets.

### 33.2 Database Roles

| Role | Grants | Used by |
|---|---|---|
| `ukyc_migrator` | Owns schema; DDL | Migration job only |
| `ukyc_app` | DML on mutable tables; INSERT/SELECT on append-only tables | Core services |
| `ukyc_verifier` *(1B)* | SELECT on `trust_registry_entries`, `trust_registry_checkpoints`, `status_lists` only | Verifier snapshot provider (separate pool; defence in depth for N3) |
| `ukyc_audit_reader` | SELECT on `audit_records`, `audit_checkpoints` filtered by tenant via security-barrier views | Audit export |

### 33.3 Table Catalogue

Mutability: **M** mutable projection/aggregate · **A** append-only · **I** immutable after insert.
PII class: **none** · **enc** (encrypted envelope) · **hmac** (keyed index only).

| Group | Table | Key columns / constraints | Mut. | PII | Phase |
|---|---|---|---|---|---|
| Tenancy | `tenants` | `tenant_id`, `kind (INSTITUTION\|PLATFORM)`, `status` | M | none | 1A |
| Tenancy | `api_principals` | `principal_id`, `tenant_id`, `key_prefix`, `key_hash (argon2id)`, `roles[]`, `status`, `rotated_from` | M | none | 1A |
| Tenancy | `institutions` | `institution_id`, `tenant_id UNIQUE`, `state`, `can_issue`, `can_rely`, `legal_entity_ref UNIQUE`, `display_name` | M (registry projection) | none | 1A (row), 1B (registry) |
| Trust | `registry_proposals` | `proposal_id`, `entry_type`, `body jsonb`, `cosignatures jsonb`, `state` | M | none | 1B |
| Trust | `trust_registry_entries` | `log_seq PK (gapless)`, `entry_type`, `body bytea`, `body_digest`, `prev_entry_hash`, `entry_hash UNIQUE`, `cosignatures`, `registry_sig`, `registry_key_id`, `proposal_id UNIQUE NULL` | A | none | 1B |
| Trust | `trust_registry_checkpoints` | `checkpoint_seq`, `tree_size`, `head_hash`, `sig`, `issued_at` | A | none | 1B |
| Trust | `signing_keys` | `key_id`, `institution_id`, `purpose`, `alg`, `public_key`, `environment`, `state`, `*_log_seq` positions, `revocation_reason`, `compromised_since_log_seq`, `previous_key_id`, `successor_key_id`, `registry_entry_hash` | M (projection) | none | 1B |
| Trust | `document_issuer_keys` | `document_issuer_id`, `key_id`, `public_key`, `state` | M (projection) | none | 1A |
| Trust | `status_lists` | `issuer_institution_id`, `list_id`, `list_version`, `signed_bytes`, `sig`, `published_at`, `next_publication_by`; UNIQUE(list_id, list_version) | A | none | 1B |
| Trust | `status_list_allocations` | `list_id`, `index`, `credential_id UNIQUE`; UNIQUE(list_id, index) | I | none | 1B |
| Identity | `identity_blocks` | see [02 §7.2](02-identity-blocks-and-reliance-graph.md#72-contents); UNIQUE(institution_id, lookup_index) where state not DISCARDED | M | hmac | 1A |
| Identity | `identity_block_versions` | PK(block_id, version_no); `claims_ct` | A | enc | 1A |
| Identity | `holder_biometric_references` | `reference_id`, `block_id`, `block_version`, `template_ct`, `template_model_id`, `quality`, `enrolled_at`, `expires_at`, `state`, `enrollment_consent_id` | M | enc | 1A |
| Identity | `reliance_links` | `link_id`, `tenant_id`, `relier_institution_id`, `relier_block_id`, `issuer_institution_id`, `issuer_lineage_ref`, `link_type`, `state`, `reliance_valid_until`, `retention_until`; UNIQUE(relier_block_id, issuer_lineage_ref) | M | none | 1B |
| Identity | `reliance_link_basis` | `link_id`, `transfer_session_id UNIQUE`, `reuse_session_id`, `decision_id`, `consent_id`, `authorization_id`, evidence ids, `credential_digest`, `presentation_receipt_digest`, policy versions; trigger validates DELIVERED/VERIFIED basis | A | none | 1B |
| Identity | `reliance_link_events` | `link_id`, `event_type`, `reason_code`, `actor`, `at` | A | none | 1B |
| Identity | `reliance_router_map` *(platform tenant)* | `issuer_lineage_ref`, `link_id`, `relier_tenant_id`, `active` | M | none | 1B |
| KYC workflow | `verification_sessions` | `session_id`, `tenant_id`, `institution_id`, `session_type`, `subtype`, `state`, `version`, `check_plan_version`, `block_id`, `transfer_session_id NULL`, `expires_at`, `review_due_at` | M | none | 1A |
| KYC workflow | `verification_checks` | `check_id`, `session_id`, `check_type`, `attempt_no`, `supersedes_check_id`, `state`, `lease_until`; UNIQUE(session_id, check_type, subject_ref, attempt_no) | M | none | 1A |
| KYC workflow | `evidence` | [03 §13.2](03-verification-ovd-evidence.md#132-evidence-record); UNIQUE(check_id) | I (core) | enc (raw response) | 1A |
| KYC workflow | `evidence_status_events` | `evidence_id`, `status`, `consumed_by`, `at`; UNIQUE(evidence_id) WHERE status='CONSUMED' | A | none | 1A |
| KYC workflow | `ovd_records` | [03 §12.3](03-verification-ovd-evidence.md#123-ovd-record-fields) | M | enc, hmac | 1A |
| KYC workflow | `raw_document_materials` | `material_id`, `ovd_id`, `blob_ref`, `dek_id`, `chunk_count`, `state`, `retention_until`, `legal_hold_ref` | M | enc (blob) | 1A |
| KYC workflow | `capture_challenges` | `challenge_id`, `context`, `session_id \| transfer_session_id`, `server_nonce_hash`, `visual_code_hash`, `active_sequence`, `consent_artefact_digest`, `state`, `expires_at` | M | none | 1A |
| Decision | `score_features` | `score_result_id`, `session_id`, `feature`, `value_ppm`, `confidence_ppm`, `source_evidence_ids`, `provider_class`, `feature_schema_version` (one row per feature of the input a result was computed from) | I | none | 1A |
| Decision | `score_results` | [09 §27.4](09-scoring-and-policy-boundaries.md#274-output-contract--scoreresult-v1) | I (core) | none | 1A |
| Decision | `decisions` | [09 §28.5](09-scoring-and-policy-boundaries.md#285-decision-record) | I (core) | none | 1A |
| Credential | `issuance_jobs` | `job_id`, `block_id`, `block_version`, `policy_version`, `state`, `signing_object bytea`, `signature`, `agent_counter`, `orphan_signature_digest` | M | none | 1B |
| Credential | `credentials` | `credential_id`, `tenant_id`, `lineage_id`, `supersedes`, `block_id`, `block_version`, `session_id`, `score_result_id`, `decision_id`, `signed_bytes`, `signature`, `receipt`, `credential_digest UNIQUE`, `status_list_id`, `status_index`, `valid_until`, `state` (projection), `key_id`, `receipt_log_seq` | M (projection) / I (signed cols) | none | 1B |
| Credential | `credential_disclosures` | `credential_id PK`, `disclosures_ct` (values + salts), `dek_id` | I | enc | 1B |
| Credential | `credential_status_events` | `credential_id`, `status`, `reason_code`, `actor`, `at` | A | none | 1B |
| Credential | `credential_documents`, `credential_evidence` | `credential_id`, `ovd_id` / `evidence_id`, salted commitment | I | none | 1B |
| Transfer | `credential_transfer_sessions` | [04 §15.12](04-credential-and-presentation.md#1512-transfer-session-record) | M | none | 1B |
| Transfer | `holder_sessions` | `holder_session_id`, `token_hash`, `transfer_session_id`, `scope`, `expires_at` | M | none | 1B |
| Transfer | `request_codes`, `share_codes` | `code_id`, `code_hash`, parent id, `state`, `expires_at`, `attempts` | M | none | 1B |
| Transfer | `deliveries` | `delivery_id`, `authorization_id UNIQUE`, `state`, `materialized_at` | M | none | 1B |
| Transfer | `delivered_claims` | `delivery_id PK`, `tenant_id` (relier), `claims_ct`, `dek_id`, `presentation_receipt` | I | enc | 1B |
| Transfer | `lineage_throttles` | `issuer_lineage_ref`, `failures_24h`, `locked_until` | M | none | 1B |
| Authorization | `consents` | [08 §23.3](08-consent-authorization-revocation.md#233-consent-artefact-transfer_disclosure) | M (state) / I (artefact) | none | 1A (onboarding types), 1B |
| Authorization | `authorizations` | [08 §24.5](08-consent-authorization-revocation.md#245-authorization-record-transfer) | M | none | 1B |
| Audit & events | `domain_events`, `outbox`, `outbox_dead_letter`, `consumer_processed_events` | [§31](#31-event-model) | A / M | none | 1A |
| Audit & events | `audit_records`, `audit_checkpoints`, `audit_chain_heads` | [§32](#32-audit-model) | A / M (heads) | none | 1A |
| Audit & events | `institution_notices` | [§31.5](#315-notices-cross-tenant-derived-messages) | M | none | 1B |
| Crypto | `wrapped_deks` | [07 §22.4](07-encryption.md#224-envelope-format) | M (destroy only) | none | 1A |
| Crypto | `kek_references` | `owner_institution_id`, `purpose`, `kek_id`, `kek_version`, `state`, `created_at`, `destroyed_at` (no key material) | M | none | 1A |
| Ops | `idempotency_records` | PK(tenant_id, principal_id, route, key), `request_hash`, `status`, `response_ref`, `expires_at` | M | none | 1A |
| Ops | `registry_nonces` | `nonce_id`, `nonce_hash`, `purpose`, `state`, `expires_at` | M | none | 1B |

**Changes from the baseline table list** (BL §22):

| Baseline | Phase 1 |
|---|---|
| `credential_versions` | **Removed**: immutable credentials; lineage + `supersedes` ([ADR-015](adr/ADR-015-immutable-historical-credentials.md)) |
| `identity_block_links` | `reliance_links` (relier-owned) |
| `identity_block_link_evidence` | `reliance_link_basis` |
| `holder_verifications` | `evidence` (types `LIVENESS`, `HOLDER_MATCH`) + `capture_challenges` |
| `trust_registry_entries` | Kept; hash-chained, co-signed, plus checkpoints |
| `features` | Kept as contract surface; stored as `score_features`, keyed by the result it produced |
| *(new)* | `issuance_jobs`, `credential_disclosures`, `credential_status_events`, `status_lists`, `raw_document_materials`, `holder_biometric_references`, `reliance_router_map`, `wrapped_deks`, `idempotency_records`, `outbox`, `audit_checkpoints`, tokens tables |

### 33.4 Key Constraints and Triggers

| # | Rule |
|---|---|
| K1 | `credentials` insert allowed only when the referenced `issuance_jobs.state = 'RECEIPT_PENDING'` in the same transaction (trigger), with non-null `signature`, `receipt` (I1). |
| K2 | `credentials.signed_bytes`, `signature`, `receipt` immutable (trigger). |
| K3 | `reliance_link_basis` insert requires the transfer in `DELIVERED` with `relying_institution_id = link.relier_institution_id` and a reuse session in `VERIFIED` (trigger; I11). |
| K4 | `evidence_status_events` allows at most one `CONSUMED` per evidence (partial unique index). |
| K5 | `capture_challenges` redemption: `UPDATE … SET state='REDEEMED' WHERE state='ISSUED' AND expires_at > now()`; zero rows → reject. |
| K6 | Generated `CHECK` constraints for every aggregate state column from the Go transition tables (I10). |
| K7 | Append-only triggers ([§32.5](#325-append-only-enforcement)). |
| K8 | `trust_registry_entries.log_seq` assigned under `pg_advisory_xact_lock(registry)`; `prev_entry_hash` must equal the previous row's `entry_hash` (trigger). |
| K9 | Every table with `tenant_id` has a composite FK or check ensuring referenced rows share `tenant_id` where same-tenant ownership is required. |

### 33.5 Phase 0 Infrastructure Alignment (P1.0)

- Align Docker Compose and CI images with the tech stack: `postgres:18-alpine` and `valkey/valkey:9-alpine` (currently 17 and 8 in `deploy/docker-compose.yml`, `.github/workflows/ci.yml`). *Not changed by this package.*
- Replace the placeholder migration with the Phase 1A migration set once Phase 1 unlocks.

## 35. Cache, Valkey and Redis Strategy

### 35.1 Position

Valkey is the default transient store (tech stack: BSD-3, wire-compatible). Redis-compatible
implementations are supported via `redis/go-redis`. **Domain code never names the vendor.** It depends on
the interfaces below. PostgreSQL is the authority for everything security-relevant ([ADR-011](adr/ADR-011-postgresql-authoritative-state.md),
[ADR-012](adr/ADR-012-valkey-default-redis-compatible-abstraction.md)).

### 35.2 Interfaces

```go
// CacheStore holds only content-addressed or version-addressed immutable material.
type CacheStore interface {
    GetImmutable(ctx context.Context, namespace, key string) ([]byte, bool, error)
    PutImmutable(ctx context.Context, namespace, key string, value []byte, ttl time.Duration) error
}

type RateLimiter interface {
    Allow(ctx context.Context, bucket string, limit Rate) (Allowed bool, retryAfter time.Duration, err error)
}

// IdempotencyStore is implemented ONLY on PostgreSQL in Phase 1.
type IdempotencyStore interface {
    Begin(ctx context.Context, scope IdempotencyScope, key string, requestHash []byte) (IdempotencyRecord, error)
    Complete(ctx context.Context, rec IdempotencyRecord, responseRef string) error
}

// SessionStore for holder sessions is PostgreSQL-backed (security state).
type SessionStore interface { /* PostgreSQL implementation only */ }

// StreamStore is reserved for Phase 3 (Valkey Streams for async ML work). No Phase 1 implementation.
type StreamStore interface{}
```

### 35.3 Use Cases

| Use case | Authoritative store | Transient acceleration (Phase 1) | Rule |
|---|---|---|---|
| Credential status | PostgreSQL (`credential_status_events`, latest list pointer) | Status-list **bodies** keyed by `(list_id, list_version)` | Pointer never cached ([08 §25.4](08-consent-authorization-revocation.md#254-cache-rule)) |
| Consent status | PostgreSQL | **None** | Changed from baseline "short-lived cache" |
| Reliance link status | PostgreSQL | **None** | Changed from baseline "cache/index" |
| Key status, institution status | PostgreSQL (registry projection) | **None** for status; public keys by `key_id` and registry entries by `log_seq` cacheable | — |
| Trust snapshot | PostgreSQL | In-process memory keyed by `checkpoint_seq` | Rebuilt when a newer checkpoint exists |
| Rate limiting | — | Valkey counters (sliding window) | Fail-closed for code redemption, capture upload and share-code issuance (return 503); fail-open with in-process limiter for read APIs |
| Idempotency | PostgreSQL | **None** | Changed from baseline "Valkey assistance" |
| Nonces, challenges, codes | PostgreSQL | **None** | Replay safety across cache restarts |
| Holder sessions | PostgreSQL | **None** | — |
| ML frame buffer | Liveness service (engine-internal; removed in uKYC mode, [05 §19.3](05-liveness-engine-integration.md#193-required-engine-change-list) E17) | — | — |
| Async stream coordination | PostgreSQL outbox | — (Valkey Streams: Phase 3) | — |

### 35.4 Operational Rules

- **Keys:** `ukyc:{env}:{namespace}:{version}:{hash}`. No PII, tenant-identifying names or raw ids in keys (hash where needed).
- **Values:** public or signed immutable material only. Never plaintext claims, templates, tokens, API keys or DEKs.
- **Deployment:** Valkey with ACL user and password, not bound to a host port in shared environments, persistence disabled (it is not a source of truth), `maxmemory-policy allkeys-lru`.
- **Failure:** the system remains correct with Valkey unavailable: it is slower, and rate-limited flows fail closed as listed above.
- **Compatibility:** only commands supported by both Valkey and Redis OSS; the CI matrix runs the cache adapter tests against both images (Phase 1B).

### 35.5 Cache-Authority Tests

| Test | Expectation |
|---|---|
| Poison status cache with ACTIVE for a revoked credential | Transfer still fails `CREDENTIAL_REVOKED` (pointer from PostgreSQL) |
| Flush Valkey mid-transfer | Challenge single-use, idempotency and consent unaffected |
| Valkey down | Code redemption returns 503 (fail closed); transfers already past redemption continue |
| Replay an Idempotency-Key after Valkey restart | Same response (PostgreSQL) |
