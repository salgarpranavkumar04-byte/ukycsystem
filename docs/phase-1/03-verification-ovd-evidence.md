# uKYC Phase 1 — Verification, OVD and Evidence

> **Status:** Accepted 2026-09-16 — implementation baseline; Phase 1A. See [README](README.md). Canonical states: [10-state-machines.md](10-state-machines.md).
> Related: [ADR-002](adr/ADR-002-separate-lifecycle-state-machines.md), [ADR-013](adr/ADR-013-ml-engine-separated-from-kyc-policy.md).

## 11. Verification Architecture

### 11.1 Session Types

| `session_type` | Subtype / mode | Owner | Purpose | FSM |
|---|---|---|---|---|
| `ONBOARDING_FULL` | `INITIAL` | Institution | First KYC for a new customer; creates a `PROVISIONAL` Identity Block | [30.4](10-state-machines.md#304-verification-session) |
| `ONBOARDING_FULL` | `CDD_REFRESH` | Institution | Periodic or event-driven CDD for an existing block; appends a block version (A1) | [30.4](10-state-machines.md#304-verification-session) |
| `ONBOARDING_REUSE` | `CLAIMS` | Relying institution | Onboard using a `DELIVERED` credential transfer plus optional own checks | [30.4](10-state-machines.md#304-verification-session) |
| `ONBOARDING_REUSE` | `LINK_ONLY` | Relying institution | Connect an existing relier block to a presented credential lineage | [30.4](10-state-machines.md#304-verification-session) |

### 11.2 Pipeline

```mermaid
flowchart LR
  S[Verification Session] --> RC[Required-check plan<br/>from policy version]
  RC --> C1[Checks<br/>attempts] --> E[Evidence<br/>immutable PASS / FAIL / UNKNOWN]
  E --> N[Signal normalisation<br/>thresholds_version]
  N --> F[Features<br/>contract surface]
  E --> HG[Hard gates]
  HG -- any FAIL --> D[Decision<br/>REJECTED, NOT_SCORED]
  HG -- all PASS --> SC[ScoringEngine<br/>score-stub-v0] --> PE[Policy engine] --> D2[Decision<br/>VERIFIED / MANUAL_REVIEW / REJECTED]
  HG -- required UNKNOWN --> PE
  D2 -- VERIFIED --> POST[Post-decision effects<br/>block version · biometric reference · issuance request]
```

**Separation of concerns** (baseline §7 intent, made concrete):

| Component | Owns | Must not |
|---|---|---|
| Verification orchestrator | Session FSM transitions; scheduling checks; collecting terminal outcomes; invoking hard gates, scoring, policy; post-decision effects | Contain check-specific rules, thresholds, or provider logic |
| Check service | Check FSM; provider invocation via outbox worker; attempt caps | Decide session outcomes |
| Evidence service | Immutable evidence records; status events; freshness | Mutate results |
| OVD service | OVD Record and Raw Document Material FSMs; source-document verification | Sign OVDs; hold institution keys |
| Policy engine | Required-check plan; hard gates; decision rules | Call providers |
| Identity Block service | Block FSM and versions; cascades | Read other institutions' blocks |

### 11.3 Check Catalogue (Phase 1)

| `check_type` | Evidence type(s) produced | Provider (Phase 1) | Hard gate? | Session stage | Freshness of evidence |
|---|---|---|---|---|---|
| `OVD_SOURCE_SIGNATURE` | `DOCUMENT_SOURCE_SIGNATURE` | DigiLocker-like stand-in + `SourceDocumentVerifier` | **Yes** (for identity OVDs) | `DOCUMENT_PENDING` | 30 days |
| `OVD_INTEGRITY` | `DOCUMENT_INTEGRITY` | Core normaliser (schema, field consistency, checksum rules) | **Yes** | `DOCUMENT_PENDING` | Session |
| `OVD_EXPIRY` | `DOCUMENT_EXPIRY` | Core rule | **Yes** | `DOCUMENT_PENDING` | Session |
| `INSTITUTION_OSV_REVIEW` | `INSTITUTION_OSV` | Institution officer via API (customer-uploaded document, e.g. utility bill) | Policy (address proof) | `DOCUMENT_PENDING` | Policy (e.g. document dated ≤ 60 days) |
| `INITIAL_LIVENESS` | `LIVENESS` (context `INITIAL_KYC`) | Liveness stand-in / engine adapter | **Yes** | `LIVENESS_PENDING` | Session |
| `IDENTITY_MATCH` | `IDENTITY_MATCH` (live capture ↔ OVD photo, 1:1) | Match stand-in / engine adapter | **Yes** | `IDENTITY_PENDING` | Session |
| `BIOMETRIC_AUTH` | `BIOMETRIC_AUTH` | UIDAI-like stand-in | Policy (optional in Phase 1) | `IDENTITY_PENDING` | Session |
| `DUPLICATE_BLOCK_CHECK` | `DUPLICATE_CHECK` | Core, via institution-scoped `lookup_index` | Policy (duplicate ⇒ `MANUAL_REVIEW`) | `IDENTITY_PENDING` | Session |
| `SANCTIONS_SCREENING` | `SANCTIONS_SCREENING` | Stand-in list (contract only; real screening later) | Policy | `IDENTITY_PENDING` | 24 h |
| `CREDENTIAL_REUSE_INTAKE` | `CREDENTIAL_REUSE` | Core: verifies a delivered transfer (receipts, commitments, presentation receipt audience) | **Yes** for `ONBOARDING_REUSE` | `REUSE_EVIDENCE_PENDING` | Until authorization expiry |

The required-check plan per `(session_type, subtype, policy_version)` is policy configuration
([09 §28](09-scoring-and-policy-boundaries.md#28-policy-boundary)); the session records the plan it
started with (`check_plan_version`).

### 11.4 Stage Progression Rules

- A stage (`DOCUMENT_PENDING`, `LIVENESS_PENDING`, `IDENTITY_PENDING`, `REUSE_EVIDENCE_PENDING`) completes when **every required check for that stage has a terminal outcome**: an Evidence record, or attempts exhausted.
- **Any hard-gate evidence `FAIL`** transitions the session directly to `DECISION_MADE` with a `ScoreResult` of status `NOT_SCORED` and a Decision `REJECTED` (reason code of the failing gate). Later stages are cancelled (their checks go to `CANCELLED`).
- **Required evidence `UNKNOWN`**, or attempts exhausted with no evidence, lets the session proceed through the remaining stages. At decision time the policy produces `INSUFFICIENT_EVIDENCE`, mapped by policy to `MANUAL_REVIEW` (default for `PROVIDER_UNAVAILABLE`) or `REJECTED` (default for `LOW_QUALITY` after cap). UNKNOWN never becomes PASS, FAIL or 0 (principle B7).
- **Attempt caps** are per check type (default 3). A retry is a **new check row** with `attempt_no + 1` and `supersedes_check_id`; history is never overwritten.
- **Provider calls are never inside a DB transaction.** The check is created as `REQUESTED` with an outbox row in one transaction. A worker claims it (`FOR UPDATE SKIP LOCKED`), marks it `IN_PROGRESS`, calls the provider with a timeout, and records the outcome in a new transaction ([10 §30.5](10-state-machines.md#305-verification-check)).
- **Manual review** is non-terminal: `MANUAL_REVIEW → VERIFIED | REJECTED` via a reviewer resolution that creates a superseding Decision, or `→ EXPIRED` when the review SLA passes.

### 11.5 Post-Decision Effects

| Decision | Effects (same transaction as `DECISION_MADE → terminal`) |
|---|---|
| `VERIFIED` (`INITIAL`) | Block `PROVISIONAL → ACTIVE`, version 1 written; Holder Biometric Reference `ENROLLED → ACTIVE` if reuse-enrollment consent exists; Issuance Job `REQUESTED` if policy `issue_credential=true`. |
| `VERIFIED` (`CDD_REFRESH`) | New block version appended; credential cascade per material change ([02 §7.4](02-identity-blocks-and-reliance-graph.md#74-lifecycle-and-cascades)); re-issuance job if policy. |
| `VERIFIED` (`ONBOARDING_REUSE`) | Relier block `ACTIVE` (new or existing); Reliance Link created ([02 §8.5](02-identity-blocks-and-reliance-graph.md#85-link-creation)). |
| `REJECTED` | Provisional block `DISCARDED`; enrolled reference `DESTROYED`; raw material follows retention rules ([§12.6](#126-lifecycle-retention-and-purge)). |
| `MANUAL_REVIEW` | None until resolution; the block stays `PROVISIONAL`; the review SLA timer is set. |

## 12. OVD Architecture

### 12.1 Two Aggregates

The baseline's single OVD lifecycle mixes three things: verifying a document, signing it, and purging its
bytes ([00 H6](00-baseline-critique.md#b-high-findings)). Phase 1 separates them:

| Aggregate | Answers | FSM |
|---|---|---|
| **OVD Record** | "Did this institution verify this document, with what result and which normalised claims?" | [30.7](10-state-machines.md#307-ovd-record) |
| **Raw Document Material** | "Where are the original bytes, under what key, until when must they be retained, and have they been destroyed?" | [30.8](10-state-machines.md#308-raw-document-material) |

**No bank signature on OVDs.** The credential signature covers salted commitments to the claims and
documents it relies on ([04 §14.3](04-credential-and-presentation.md#143-salted-commitments)). A separate
bank OVD signature adds a second signing path without adding a verifiable property. The **source-document
issuer's** signature (DigiLocker-like) is a different thing: it is *verified*, as evidence.

### 12.2 Sources

| `source_type` | Description | Signed at source? | Assurance ceiling |
|---|---|---|---|
| `SIGNED_SOURCE_PULL` | Pulled from a DigiLocker-like repository after customer authorisation (stand-in in Phase 1); the document is signed by its issuing authority | Yes (`ukyc/source-document/v1` in stand-in; real XML-DSig / PDF signatures later via the same interface) | `AL2` |
| `CUSTOMER_UPLOAD` | Uploaded by the customer (e.g. electricity bill, rent agreement) and reviewed by an institution officer (`INSTITUTION_OSV`), as the product owner requested (A2) | No | `AL1` |
| *(future)* `REGISTRY_FETCH` | Central KYC registry or other regulated source | Varies | Policy |

### 12.3 OVD Record Fields

| Field | Stored as | Notes |
|---|---|---|
| `ovd_id` (`ovd_`), `tenant_id`, `institution_id`, `session_id` | UUID | — |
| `source_type`, `document_type` | enum | `document_type ∈ {PAN, PASSPORT, DRIVING_LICENCE, VOTER_ID, AADHAAR_DERIVED, UTILITY_BILL, OTHER}` |
| `document_issuer_id` | text | Resolves in the `DOCUMENT_ISSUER` trust list for signed sources. |
| `normalised_claims_ct` | AES-256-GCM (C2) | Claim values as canonical JSON, including `original_bytes_digest`. |
| `claim_names[]` | plaintext | No values. |
| `document_number_masked` | text | e.g. last 4 characters only. |
| `document_number_index` | HMAC (institution-scoped index key) | Duplicate detection within the institution only. |
| `document_expiry` | date | Bounds credential validity. |
| `photo_material_id` | FK → Raw Document Material | Photo extracted from the source for `IDENTITY_MATCH`. Never used as a holder biometric reference. |
| `state`, `version` | enum, int | FSM [30.7](10-state-machines.md#307-ovd-record). |
| `verified_at`, `source_status_checked_at` | timestamptz | — |
| `raw_material_ids[]` | FK | — |
| `check_ids[]`, `evidence_ids[]` | FK | Provenance. |

### 12.4 Canonical Form

- Normalised claims are canonical JSON (JCS, strict profile) with a per-`document_type` schema:
  normalised names (NFC, whitespace-collapsed, case preserved), ISO-8601 dates, a structured address.
- Issuance-time commitments are computed from these canonical values with fresh per-credential salts.
  The OVD Record itself stores no unsalted digests of low-entropy fields.

### 12.5 Source Document Verification

```go
type SourceDocumentVerifier interface {
    // Verify checks the document's issuer signature against the DOCUMENT_ISSUER trust list
    // and returns normalised claims plus a result. It never consults institution signing keys.
    Verify(ctx context.Context, doc SourceDocument) (SourceVerification, error)
}

type SourceVerification struct {
    Result         EvidenceResult // PASS | FAIL | UNKNOWN
    ReasonCodes    []string       // e.g. DOC_SIG_INVALID, DOC_ISSUER_UNTRUSTED, DOC_TRUST_LIST_UNAVAILABLE
    IssuerID       string
    IssuerKeyID    string
    Claims         CanonicalClaims
    ProviderClass  ProviderClass  // STAND_IN in Phase 1
}
```

| Condition | Result | Reason |
|---|---|---|
| Signature valid; issuer key `ACTIVE` in the `DOCUMENT_ISSUER` list | `PASS` | — |
| Signature invalid, or document modified | `FAIL` (hard gate) | `DOC_SIG_INVALID` |
| Issuer not in the trust list, or key revoked | `FAIL` (hard gate) | `DOC_ISSUER_UNTRUSTED` |
| Trust list unavailable or stale; provider timeout | `UNKNOWN` | `DOC_TRUST_LIST_UNAVAILABLE`, `PROVIDER_UNAVAILABLE` |
| Document expired | `FAIL` via `OVD_EXPIRY` | `DOC_EXPIRED` |

`DOCUMENT_ISSUER` keys live in a separate registry namespace ([06 §21.2](06-signatures-trust-registry-keys.md#212-registry-structure))
and can never verify credentials.

### 12.6 Lifecycle, Retention and Purge

- **OVD Record:** `RECEIVED → VERIFYING → VERIFIED | REJECTED | INCONCLUSIVE`; `INCONCLUSIVE → VERIFYING` (new check attempt); `VERIFIED → EXPIRED | SOURCE_REVOKED | SUPERSEDED`.
- **Raw Document Material:** `STAGED_ENCRYPTED → RETAINED → PURGE_PENDING → PURGED`; `RETAINED ↔ LEGAL_HOLD`; `STAGED_ENCRYPTED → PURGE_PENDING` when the session is rejected or discarded **and** policy does not require retention.
- **Retention** is keyed to the owning Identity Block lifecycle (`retention_until = block closed_at + retention_period`). The exact periods need confirming against PMLA record-keeping and related rules: **requires legal review (Phase 6)**. Phase 1 ships a configurable period and a manual purge command. The scheduler is Phase 2.
- **Purge** is crypto-shredding plus blob deletion ([07 §22.10](07-encryption.md#2210-temporary-document-encryption-retention-and-purge)). Purging raw bytes **does not** change the OVD Record's verification state, the evidence, or credential commitments.

### 12.7 National Identifier Handling

**Requires legal review (Phase 6).**

- Full Aadhaar numbers are never stored. `AADHAAR_DERIVED` documents keep masked numbers or reference tokens only.
- Aadhaar-derived data is never a PortableCredential claim and never the source of a Holder Biometric Reference.
- Test data never uses real-looking national identifier formats. Stand-in fixtures use UUID-shaped references (roadmap Phase 4 rule, applied from Phase 1).

## 13. Evidence Architecture

### 13.1 Check vs Evidence

| | Verification Check | Evidence |
|---|---|---|
| Represents | One **attempt** to obtain a result | The **result** of a completed attempt |
| Lifecycle | `REQUESTED → IN_PROGRESS → COMPLETED \| ERRORED \| TIMED_OUT \| CANCELLED` | Immutable record; status `ACTIVE → SUPERSEDED \| EXPIRED \| INVALIDATED \| CONSUMED` via append-only events |
| Retry | New row, `attempt_no + 1` | — |
| Cardinality | `COMPLETED` produces exactly one Evidence; `ERRORED`/`TIMED_OUT` produce none | One per completed check; plus one core-produced `UNKNOWN(PROVIDER_UNAVAILABLE)` when attempts are exhausted |
| FSM | [30.5](10-state-machines.md#305-verification-check) | [30.6](10-state-machines.md#306-evidence) |

### 13.2 Evidence Record

| Field | Notes |
|---|---|
| `evidence_id` (`ev_`), `tenant_id`, `institution_id` | — |
| `session_id` \| `transfer_session_id` | Exactly one. |
| `check_id` | Null only for the core-produced exhaustion record. |
| `evidence_type` | [§13.3](#133-evidence-types). |
| `context` | `INITIAL_KYC` \| `CDD_REFRESH` \| `CREDENTIAL_PRESENTATION` \| `ONBOARDING_REUSE`. |
| `result` | `PASS` \| `FAIL` \| `UNKNOWN`. |
| `reason_codes[]` | Normalised vocabulary. |
| `signals` | Normalised signals ([05 §19.2](05-liveness-engine-integration.md#192-provider-contract-v1)), **internal only**; never exported to relying parties. |
| `quality` | 0–1000 integer (no floats in canonical records). |
| `provider_id`, `provider_version`, `provider_class` | `provider_class ∈ {STAND_IN, UNVALIDATED_MODEL, VALIDATED}` (principle N7). |
| `model_id`, `model_version`, `weights_digest` | For ML-derived evidence. |
| `thresholds_version` | Core thresholds used to derive `result` from signals. |
| `input_digest` | `HMAC(evidence_input_key, capture or document digest)`; supports duplicate-capture detection without storing raw input. |
| `capture_id`, `challenge_id` | For liveness and match evidence. |
| `response_signature_status` | For signed stand-in responses: `VERIFIED` \| `INVALID` \| `NOT_SIGNED`. |
| `observed_at` (provider), `recorded_at` (core `now()`) | Ordering uses `recorded_at`. |
| `valid_until` | Freshness bound. |
| `consumed_by` | Session or transfer that consumed single-use evidence. |
| `raw_response_ct` | Optional C8 envelope. |
| `status` (projection) | From `evidence_status_events`. |

### 13.3 Evidence Types

| Evidence type | Produced by | Contexts | Used as |
|---|---|---|---|
| `DOCUMENT_SOURCE_SIGNATURE` | `SourceDocumentVerifier` | INITIAL_KYC, CDD_REFRESH | Hard gate |
| `DOCUMENT_INTEGRITY` | Core normaliser | INITIAL_KYC, CDD_REFRESH | Hard gate |
| `DOCUMENT_EXPIRY` | Core | INITIAL_KYC, CDD_REFRESH | Hard gate |
| `INSTITUTION_OSV` | Institution officer | INITIAL_KYC, CDD_REFRESH | Policy input / feature |
| `LIVENESS` | Liveness provider | INITIAL_KYC, CREDENTIAL_PRESENTATION | Hard gate |
| `IDENTITY_MATCH` | Match provider (live ↔ OVD photo) | INITIAL_KYC, CDD_REFRESH | Hard gate |
| `HOLDER_MATCH` | Match provider (live ↔ issuer reference) | CREDENTIAL_PRESENTATION | Hard gate |
| `BIOMETRIC_AUTH` | UIDAI-like stand-in | INITIAL_KYC | Policy input |
| `DUPLICATE_CHECK` | Core | INITIAL_KYC | Policy input |
| `SANCTIONS_SCREENING` | Stand-in (contract) | INITIAL_KYC, CDD_REFRESH, ONBOARDING_REUSE | Policy input |
| `CREDENTIAL_AUTHENTICITY` | Verifier module | CREDENTIAL_PRESENTATION | Hard gate |
| `CREDENTIAL_VALIDITY` | Status evaluator | CREDENTIAL_PRESENTATION | Hard gate |
| `CREDENTIAL_REUSE` | Reuse intake | ONBOARDING_REUSE | Hard gate |

### 13.4 Result Semantics

| Result | Meaning | Never means |
|---|---|---|
| `PASS` | The check produced a trustworthy positive result under `thresholds_version` | "Good enough because nothing failed" |
| `FAIL` | The check produced a trustworthy negative result | "Provider did not answer" |
| `UNKNOWN` | No trustworthy determination was possible | A soft fail, a soft pass, or a zero feature |

`UNKNOWN` reason codes: `PROVIDER_UNAVAILABLE`, `PROVIDER_TIMEOUT`, `LOW_QUALITY`,
`INCONCLUSIVE_SIGNAL`, `HOLDER_REFERENCE_UNAVAILABLE`, `TRUST_DATA_STALE`,
`RESPONSE_SIGNATURE_INVALID` (a signed stand-in response failing verification is treated as UNKNOWN
**and** raises an integrity alert, because the provider itself is suspect).

### 13.5 Signal Normalisation

- Providers return **signals**, not decisions ([ADR-013](adr/ADR-013-ml-engine-separated-from-kyc-policy.md)).
- The core's `SignalInterpreter` applies a versioned thresholds file (`thresholds-v0`) per `evidence_type` and `model_id` to produce `result`.
- ML-local thresholds (e.g. the engine's 0.85 / 0.40 / 80.0) are **ignored** as policy; they may inform the initial `thresholds-v0` values, labelled unvalidated.
- **Features** (contract surface for the scoring engine): `{feature_name, value, confidence, source_evidence_ids, feature_schema_version}`. In Phase 1 features are passed through to `score-stub-v0` without weighting ([09 §27](09-scoring-and-policy-boundaries.md#27-scoring-boundary)).

### 13.6 Provider Class Rules

| `provider_class` | Allowed to satisfy hard gates | Allowed in credentials |
|---|---|---|
| `STAND_IN` | `ENV=dev` only | Only with `environment=dev` credentials |
| `UNVALIDATED_MODEL` | `ENV=dev` or `ENV=test` only | Only with `environment ∈ {dev, test}` |
| `VALIDATED` | All environments (requires a model registry entry with `approval_status=APPROVED`, Phase 3) | Yes |

## Stand-In Providers

The product owner needs prototype providers because live bodies and real registries are unavailable
(A2). The roadmap reserves *adversarial mocks* for Phase 4. Phase 1 therefore ships **stand-ins**:
contract-shaped, deterministic, dev-only substitutes that exercise each result class of each contract
once. They are not a scenario-injection harness.

| Stand-in | Contract | Behaviour | Signed responses | Used in |
|---|---|---|---|---|
| **DigiLocker-like signed-document source** | `DocumentSourceProvider.Fetch(consent_code, document_type)` → `SourceDocument` | Returns issuer-signed documents (`ukyc/source-document/v1`) for fixture subjects, with a photo | Yes, `document_issuer` dev key in the `DOCUMENT_ISSUER` list | `OVD_SOURCE_SIGNATURE`, photo for `IDENTITY_MATCH` |
| **UIDAI-like biometric authentication** | `BiometricAuthProvider.Authenticate(subject_token, capture_digest, txn_id, nonce)` → `{result, txn_id, nonce, response_code}` | Yes/no authentication for fixture subjects; **initial KYC only**, never at transfer (avoids relying parties collecting national identifiers) | Yes, stand-in key; echoes `txn_id` and `nonce` | `BIOMETRIC_AUTH` |
| **Liveness + 1:1 match** | Liveness Provider Contract v1 ([05 §19.2](05-liveness-engine-integration.md#192-provider-contract-v1)) | Deterministic outcomes from capture fixture metadata | Yes, stand-in key | `LIVENESS`, `IDENTITY_MATCH`, `HOLDER_MATCH` |
| **Sanctions list** | `ScreeningProvider.Screen(normalised_name, dob)` | Fixed tiny list; exact-match only | No | `SANCTIONS_SCREENING` |

**Fixture catalogue** (one fixture per contract result class; no randomness):

| Fixture subject | Document source | Biometric auth | Liveness | Match | Purpose |
|---|---|---|---|---|---|
| `fx-pass-001` | valid signed PAN + DL | PASS | PASS | PASS | Happy path |
| `fx-docsig-fail-002` | tampered signature | — | — | — | Hard gate `DOC_SIG_INVALID` |
| `fx-doc-expired-003` | valid but expired DL | — | — | — | Hard gate `DOC_EXPIRED` |
| `fx-provider-unknown-004` | provider timeout | — | — | — | `UNKNOWN(PROVIDER_TIMEOUT)` → retries → exhaustion |
| `fx-spoof-005` | valid | PASS | FAIL | not run | `LIVENESS_FAILED` |
| `fx-mismatch-006` | valid | PASS | PASS | FAIL | `HOLDER_MISMATCH` / identity match fail |
| `fx-lowquality-007` | valid | PASS | UNKNOWN(LOW_QUALITY) | not run | Retry then `INCONCLUSIVE` |
| `fx-osv-address-008` | customer-uploaded utility bill | — | PASS | PASS | `INSTITUTION_OSV` path, AL1 address |
| `fx-duplicate-009` | valid, same `lookup_index` as `fx-pass-001` | PASS | PASS | PASS | Duplicate → `MANUAL_REVIEW` |
| `fx-sanctions-010` | valid, on stand-in list | PASS | PASS | PASS | Sanctions → policy |

**Rules.**

- Stand-ins live under `providers/standin/*`, compiled only with the `dev` build tag, and refuse to start unless `ENV=dev`.
- Every evidence record from a stand-in has `provider_class=STAND_IN`. Hard gates reject it outside dev (invariant I8).
- Fixture identifiers are UUID-shaped or `fx-*` tokens, never real-looking PAN, Aadhaar, passport or phone formats.
- **Out of scope until Phase 4:** configurable latency distributions, malformed payloads, replay injection, conflicting models, and provider outage chaos.
