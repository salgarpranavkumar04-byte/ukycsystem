# uKYC Phase 1 — Credentials, Transfer, Liveness and Holder Matching

> **Status:** Accepted 2026-09-16 — implementation baseline; Phase 1B (initial liveness and identity-match evidence land in Phase 1A). See [README](README.md).
> Canonical state names: [10-state-machines.md](10-state-machines.md). Related ADRs:
> [ADR-006](adr/ADR-006-separate-initial-and-transfer-liveness.md), [ADR-007](adr/ADR-007-separate-liveness-and-holder-match.md),
> [ADR-015](adr/ADR-015-immutable-historical-credentials.md), [ADR-016](adr/ADR-016-no-implicit-global-score.md),
> [ADR-020](adr/ADR-020-single-capture-holder-verification.md), [ADR-022](adr/ADR-022-portable-credential-vs-issuer-record.md),
> [ADR-023](adr/ADR-023-per-claim-salted-commitments.md).

## 14. Credential Architecture

### 14.1 Two Records, One Credential

The baseline puts Bank A's score, tier, decision and internal reason codes inside the artefact Bank B
receives ([00 H3](00-baseline-critique.md#b-high-findings)). This package separates the two concerns.

| | **IssuerCredentialRecord** | **PortableCredential** |
|---|---|---|
| Purpose | Bank A's internal, auditable record of *why* it issued | The signed, immutable artefact a relying party verifies |
| Visible to | Issuing institution only | Relying parties, via a consented transfer only |
| Signed | No (rows are append-only) | Yes: Bank A `credential_signing` key, context `ukyc/credential/v1` |
| Contains score / tier / decision / internal reason codes | **Yes** | **No** |
| Contains subject reference, block id, session id | **Yes** | **No** |
| Contains claim values | Encrypted disclosure material (C5) | **No.** Salted commitments only |
| Mutability | Append-only; status by events | Immutable bytes |
| Storage | `credentials` row + `credential_disclosures` + status events | `credentials.signed_bytes`, `signature`, `receipt` |

### 14.2 PortableCredential v1

Transmitted as an envelope. `signed` is the exact JCS object that was signed ([06 §20.1](06-signatures-trust-registry-keys.md#201-algorithm-and-canonical-form)).

```json
{
  "signed": {
    "ctx": "ukyc/credential/v1",
    "hdr": {
      "typ": "PortableCredential",
      "issuer_institution_id": "inst_01HBANKA",
      "key_id": "key_01HBANKA_CS_2026A",
      "alg": "Ed25519"
    },
    "payload": {
      "schema": "ukyc.portable-credential.v1",
      "credential_id": "crd_01J9…",
      "credential_lineage_id": "lin_01J9…",
      "supersedes": "crd_01J7…",
      "environment": "dev",
      "issued_at": "2026-09-20T10:15:00Z",
      "valid_from": "2026-09-20T10:15:00Z",
      "valid_until": "2027-09-20T00:00:00Z",
      "evidence_basis": "DIRECT_VERIFICATION",
      "assurance": {
        "overall_level": "AL2",
        "claims": [
          { "name": "legal_name", "level": "AL2", "methods": ["OVD_SOURCE_SIGNATURE"], "verified_at": "2026-09-20T10:09:12Z", "commitment": "q3N…" },
          { "name": "date_of_birth", "level": "AL2", "methods": ["OVD_SOURCE_SIGNATURE"], "verified_at": "2026-09-20T10:09:12Z", "commitment": "Zp1…" },
          { "name": "address", "level": "AL1", "methods": ["INSTITUTION_OSV"], "verified_at": "2026-09-20T10:12:40Z", "commitment": "u8K…" }
        ]
      },
      "verification_summary": {
        "document": { "result": "PASS", "ovd_types": ["PAN", "DRIVING_LICENCE"], "provider_classes": ["STAND_IN"] },
        "initial_liveness": { "result": "PASS", "context": "INITIAL_KYC", "provider_class": "STAND_IN", "observed_at": "2026-09-20T10:10:02Z" },
        "identity_match": { "result": "PASS", "method": "LIVE_TO_OVD_PHOTO_1TO1", "provider_class": "STAND_IN" }
      },
      "holder_binding": {
        "method": "ISSUER_ENROLLED_FACE_1TO1",
        "enrolled_at": "2026-09-20T10:10:02Z",
        "reference_max_age_days": 365,
        "enrollment_assurance": "AL2"
      },
      "provenance": {
        "credential_schema_version": "1",
        "policy_version": "policy-v1.0.0",
        "scoring_engine_version": "score-stub-v0",
        "feature_schema_version": "features-v0",
        "thresholds_version": "thresholds-v0",
        "model_versions": ["standin-liveness-0.1.0", "standin-match-0.1.0"]
      },
      "document_commitments": ["Hc2…", "T0a…"],
      "evidence_commitments": ["k9L…", "pQ2…", "mV7…"],
      "status": { "list_id": "sl_01HBANKA_2026_09", "index": 48213 }
    }
  },
  "sig": "base64url(Ed25519 signature over JCS(signed))",
  "receipt": {
    "signed": {
      "ctx": "ukyc/issuance-receipt/v1",
      "hdr": { "typ": "IssuanceReceipt", "key_id": "key_platform_trustlog_2026Q3", "alg": "Ed25519" },
      "payload": {
        "log_seq": 104233,
        "credential_digest": "base64url(SHA-256(JCS(signed)))",
        "issuer_institution_id": "inst_01HBANKA",
        "key_id": "key_01HBANKA_CS_2026A",
        "logged_at": "2026-09-20T10:15:01Z"
      }
    },
    "sig": "base64url"
  }
}
```

**Mapping to the Master Prompt field list.**

| Required field | Where it lives | Rationale |
|---|---|---|
| `credential_id` | Portable `payload.credential_id` | — |
| `credential_version` | Portable `provenance.credential_schema_version` + `credential_lineage_id` / `supersedes` | A signed credential never gets "version 2"; re-issuance is a new credential in the same lineage ([ADR-015](adr/ADR-015-immutable-historical-credentials.md)). |
| `issuer_institution_id` | Portable `hdr` (signed) | — |
| `subject_reference` | IssuerCredentialRecord only | An institution-scoped identifier must not become a cross-RP correlator. Holder binding replaces it for relying parties. |
| `identity_block_reference` | IssuerCredentialRecord only | Same reason ([00 C7](00-baseline-critique.md#a-critical-findings)). |
| Issuance time, validity window | Portable `issued_at`, `valid_from`, `valid_until`; authoritative ordering by `receipt.log_seq` | `issued_at` is signer-asserted and informational ([06 §20.4](06-signatures-trust-registry-keys.md#204-verification-algorithm-relying-party-verifier)). |
| `assurance_level` | Portable `assurance.overall_level` and per-claim `level` | — |
| `score`, `tier`, `decision`, `reason_codes[]` | IssuerCredentialRecord only | No implicit global score ([ADR-016](adr/ADR-016-no-implicit-global-score.md)). A portable credential exists only for a VERIFIED decision, so `decision` is implied. |
| `verification_summary` | Portable (results, methods, provider classes; no scores or distances) | — |
| `model_version`, `policy_version`, `feature_schema_version` | Portable `provenance` | Lets relying-party policy reject unvalidated provenance. |
| `document_commitments[]`, `evidence_commitments[]` | Portable, salted ([§14.3](#143-salted-commitments)) | Dictionary-resistant ([00 H1](00-baseline-critique.md#b-high-findings)). |
| Signature algorithm, `key_id` | Portable `hdr` (inside signed bytes) | Substitution-resistant. |
| Signature timestamp | Portable `issued_at` (hint) + `receipt.payload.logged_at` / `log_seq` (authoritative) | [00 C4](00-baseline-critique.md#a-critical-findings). |
| Digital signature | Envelope `sig` | — |

**Assurance levels (Phase 1 vocabulary, policy-configurable meaning).**

| Level | Meaning |
|---|---|
| `AL1` | Claim verified by institution review of a customer-supplied document (`INSTITUTION_OSV`) or a single non-signed source. |
| `AL2` | Claim verified against a cryptographically signed source document plus live-person evidence at issuance. |
| `AL3` | *(reserved)* AL2 plus validated ML provenance and holder device-key binding (Phase 2–3). |

Relying-party policy decides what each level is worth. Levels are claims about *method*, not a risk score.

### 14.3 Salted Commitments

| Commitment | Construction | Disclosed to relier as |
|---|---|---|
| Claim `i` | `base64url( SHA-256( "ukyc-claim-v1" ‖ 0x00 ‖ salt_i ‖ JCS([name_i, value_i]) ) )`, where `salt_i` is 128 random bits, **fresh per claim per credential** | `{name_i, value_i, salt_i}` for each authorised claim only |
| Document `j` | `SHA-256( "ukyc-doc-v1" ‖ 0x00 ‖ salt_j ‖ SHA-256(original_bytes_j) )` | Not disclosed in Phase 1 (raw documents are not delivered); kept for issuer audit and dispute |
| Evidence `k` | `SHA-256( "ukyc-evidence-v1" ‖ 0x00 ‖ salt_k ‖ JCS(evidence_core_k) )`, where `evidence_core` is `{evidence_id, check_type, result, provider_class, model_id, observed_at}` | Not disclosed in Phase 1 |

- Per-claim salts mean disclosing one claim reveals nothing about the others ([ADR-023](adr/ADR-023-per-claim-salted-commitments.md)).
- Salts and values are stored encrypted as disclosure material (C5) under Bank A's `pii` KEK ([07 §22.2](07-encryption.md#222-sensitive-payload-classes)).
- The relier verifies each disclosed claim by recomputing the commitment and comparing it with the signed value.

### 14.4 Validity Window

```
valid_until = min(
  valid_from + policy.max_credential_age,          # e.g. 365 days
  identity_block.cdd_due_at,                       # periodic CDD refresh (A1)
  min(ovd_record.document_expiry for OVDs used),   # e.g. driving licence expiry
  holder_biometric_reference.expires_at            # template max age
)
```

Relying parties evaluate `valid_until` with ±60 s tolerance against PostgreSQL `now()` at validation,
at authorization and at delivery release.

### 14.5 Immutability and Re-Issuance

A later transfer, reliance or status change never mutates the signed bytes, the original score,
decision, liveness result, verification timestamps, OVD results or issuer signature. Enforcement: the
runtime DB role has no `UPDATE` on signed columns, plus a trigger ([11 §33](11-events-audit-data-model-cache.md#33-database-model)).

| Trigger for re-issuance | New credential? | Old credential status |
|---|---|---|
| CDD refresh produces a new Identity Block version with a material claim change (name, DOB, OVD revoked) | Yes, after a new verification session | `REVOKED` (reason `MATERIAL_CHANGE`) |
| CDD refresh with only non-material changes (address) | Yes, if the issuer policy wants the new claim portable | `SUPERSEDED` |
| Holder biometric reference re-enrolled | Yes (new `holder_binding.enrolled_at`) | `SUPERSEDED` |
| Signing key compromise, credential in SUSPECT window | Yes, after re-verification | `SUPERSEDED` (or `REVOKED` if re-verification fails) |
| Planned key rotation | No | Unchanged (still VALID) |

Re-issuance keeps `credential_lineage_id`, sets `supersedes`, and issues a new `credential_id`,
status-list index and receipt.

### 14.6 Reliance-Based Issuance Cap (Non-Transitivity)

If Bank B later issues its own credential for a customer onboarded **only** through reuse of Bank A's
credential:

- `evidence_basis = "RELIANCE"` and `upstream = { credential_digest }` are mandatory.
- Every claim's `level` is ≤ the upstream claim's level. `overall_level` is ≤ the upstream level.
- `valid_until` ≤ the upstream `valid_until`.
- Default policy: relying parties reject `RELIANCE`-basis credentials for onboarding. Phase 1 issuers may
  not issue on reliance alone unless their policy explicitly allows it (default: **not allowed**).

This stops assurance from being "laundered" A → B → C, which is the credential-level form of the
non-transitivity rule ([02 §9](02-identity-blocks-and-reliance-graph.md#9-link-semantics)).

### 14.7 Issuance Flow

Detailed FSM: [10 §30.12](10-state-machines.md#3012-issuance-job). Sequence: [13 §36](13-end-to-end-flows.md#36-initial-kyc-sequence-diagram).

1. The session reaches `VERIFIED`, and the Identity Block version is `ACTIVE`.
2. An Issuance Job is created in state `REQUESTED` (idempotent on `(session_id, block_version)`).
3. **Assemble** (`PAYLOAD_ASSEMBLED`): choose portable claims per issuer policy; draw salts; compute commitments; encrypt disclosure material (C5); allocate a status-list index; compute `valid_until`; build the JCS signing object.
4. **Sign** (`SIGNATURE_PENDING`): call Bank A's signing agent; retry with backoff on unavailability.
5. **Receipt** (`RECEIPT_PENDING`): the trust signer verifies Bank A's signature (it logs only validly signed credentials), appends `CREDENTIAL_LOGGED`, and returns the receipt.
6. **Complete** (`COMPLETED`): in one transaction, insert the `credentials` row (signed bytes, signature, receipt), the IssuerCredentialRecord references, and a status event `ACTIVE`; emit `CredentialIssued`.

No credential row exists before step 6 (invariant I1).

**Phase 1B implementation notes (Sprint 1.5 batch 4)** (`internal/domain/credential`).

- **Requests.** A timer job requests issuance for VERIFIED sessions whose block version has no job, under a
  policy that issues (09 §28.3). The job is the session's block version under the policy its decision
  used, one per `(block_id, block_version, policy_version)`.
  - A request checks only what it can judge: the session is VERIFIED, its block ACTIVE and its policy
    issuing.
  - Whether the issuer may issue, has an ACTIVE key, and has a holder reference when policy requires one
    is checked at assembly, for every job. An issuance that cannot proceed is therefore a FAILED job with
    its reason, never a request silently not made.
  - An institution's own request is also answered at once: a 422 with the reason (batch 8).
- **Claims and levels.** A block does not record which document each claim came from; it derives them
  from its primary document. So every claim takes that document's method:
  - `OVD_SOURCE_SIGNATURE` for a source-signed pull: `AL2` with PASS liveness and identity-match
    evidence, `AL1` otherwise;
  - `INSTITUTION_OSV` for an upload: `AL1`.
- **Document commitments.** These cover each document material's keyed digest (HMAC under the
  institution's digest key), not a plain `SHA-256(original_bytes)` as the §14.3 table has it.
  - Issuance assembly may open `pii` keys only (07 §22.7), so it cannot read a document to hash it.
  - An unkeyed hash of a document would let two institutions holding the same file recognise each
    other's customer.
  - The commitment's construction and domain tag are unchanged, and the issuer can still open it in a
    dispute.
- **Validity.** `valid_until` is the least of `valid_from` + `max_credential_age_days`, the block's CDD
  due date, every document's expiry and the holder reference's expiry (§14.4), to the second.
- **The signature is the registry's to judge.** The agent's signature must verify under the key the
  registry holds for that key id, not the key the agent advertises. A valid signature by a key revoked
  while the job waited is kept as an orphan, never logged.
- **Failure.** A failed or cancelled job releases its status index and destroys its disclosure key. If a
  signature was made, the job keeps its digest as `orphan_signature_digest`.
  - Retries (agent or trust signer unreachable) back off from 5 s, doubling to at most an hour, for 33
    attempts: about a day (§30.12; 12 until batch 8). Assembly gets 5.
  - A refusal (by the agent or the registry) fails the job at once.
- **Following the block.**
  - A block suspended, revoked or closed cancels its jobs that have not reached the agent (a block
    dependent).
  - A dispatched job checks the block before asking for a signature and before asking for a receipt.
  - Completion locks the block with the job, so the credential is never inserted beside a block that
    has just left ACTIVE.
- **Re-issuance.** A job for a block with a standing credential continues its lineage and supersedes it
  in the completing unit (§14.5).

### 14.8 Linkability (accepted Phase 1 risk)

`credential_id`, signature bytes, commitments and status index are stable across presentations. Two
relying parties that collude can recognise the same credential. Mitigations in Phase 1:

- Relying parties interact through `presentation_id`, not `credential_id`, in APIs.
- A credential reaches a relying party only after holder consent.

Unlinkable presentation (batch issuance of one credential per relying party, or BBS+ selective disclosure)
is evaluated in Phase 5 ([16 §47](16-phase-boundaries-and-roadmap.md#47-open-decisions)).

## 15. Credential Transfer Architecture

### 15.1 Question Answered

A **Credential Transfer Session** (external name: *presentation*, id `presentation_id = cts_…`)
answers: *may the person presenting now exercise this existing Bank A credential, for this relying
institution and purpose, and which claims may be materialised to it?* It is a separate aggregate from
the Verification Session. It never changes the credential.

### 15.2 Participants and Channels

| Participant | Channel | Knows before holder verification |
|---|---|---|
| Relying party (Bank B) | Tenant API | Its own request (`requested_claims`, purpose, `min_assurance`) and an `IN_PROGRESS` / `NOT_COMPLETED` projection |
| Holder | Platform-hosted holder flow (API + minimal dev page) | The request (recipient, purpose, requested claims) and the selected credential's issuer and claims |
| Issuer (Bank A) | Tenant API (share codes) | That its customer generated a share code; **not** which relying party it was used with |
| Platform | Internal | Everything needed to orchestrate; recorded in audit |

**Codes.**

| Code | Issued by | To | Format | TTL | Single use | Rate limit |
|---|---|---|---|---|---|---|
| **Request code** | Platform on Bank B's request | Bank B's channel shows it to the customer (QR / typed) | 128-bit random; QR payload plus a 10-character human form | 15 min | Yes (redeemed on engagement) | 5 redemption attempts per code; 20 per source per minute |
| **Share code** | Platform on Bank A's request (Bank A authenticates its own customer in its own channel) | Bank A's channel shows it to the customer | 128-bit random; 10-character human form | 10 min | Yes | As above |

A relying party never supplies or learns a holder identifier ([principle N5](01-overview-scope-principles.md#4-design-principles)).

### 15.3 Lifecycle Summary

Full transition table: [10 §30.14](10-state-machines.md#3014-credential-transfer-session).

```mermaid
stateDiagram-v2
  [*] --> REQUESTED: RP creates request
  REQUESTED --> HOLDER_ENGAGED: holder redeems request code
  HOLDER_ENGAGED --> CREDENTIAL_SELECTED: holder redeems issuer share code
  CREDENTIAL_SELECTED --> ISSUER_SIGNATURE_VERIFIED: verifier VALID
  ISSUER_SIGNATURE_VERIFIED --> CREDENTIAL_VALIDATED: status ACTIVE, time valid, assurance ≥ min
  CREDENTIAL_VALIDATED --> CONSENT_CAPTURED: holder confirms platform-rendered consent
  CONSENT_CAPTURED --> HOLDER_VERIFICATION_PENDING: challenge issued
  HOLDER_VERIFICATION_PENDING --> HOLDER_VERIFIED: liveness PASS and match PASS (same capture)
  HOLDER_VERIFIED --> PRE_DISCLOSURE_ACCEPTED: RP pre-disclosure policy ACCEPT
  PRE_DISCLOSURE_ACCEPTED --> AUTHORIZED: re-checks pass
  AUTHORIZED --> DELIVERY_PENDING: delivery AVAILABLE
  DELIVERY_PENDING --> DELIVERED: delivery MATERIALIZED
  DELIVERED --> [*]

  CREDENTIAL_SELECTED --> CREDENTIAL_SIGNATURE_INVALID
  CREDENTIAL_SELECTED --> CREDENTIAL_INVALID: SUSPECT (key compromise window)
  CREDENTIAL_SELECTED --> INCONCLUSIVE: trust snapshot or receipt UNKNOWN after retries
  ISSUER_SIGNATURE_VERIFIED --> CREDENTIAL_REVOKED
  ISSUER_SIGNATURE_VERIFIED --> CREDENTIAL_EXPIRED
  ISSUER_SIGNATURE_VERIFIED --> CREDENTIAL_INVALID: suspended, superseded, below assurance
  ISSUER_SIGNATURE_VERIFIED --> INCONCLUSIVE: status list stale after retries
  CREDENTIAL_VALIDATED --> CONSENT_DENIED
  HOLDER_VERIFICATION_PENDING --> LIVENESS_FAILED
  HOLDER_VERIFICATION_PENDING --> HOLDER_MISMATCH
  HOLDER_VERIFICATION_PENDING --> INCONCLUSIVE: UNKNOWN after max attempts
  HOLDER_VERIFIED --> POLICY_REJECTED
  HOLDER_VERIFIED --> CONSENT_REVOKED: holder revokes
  PRE_DISCLOSURE_ACCEPTED --> CREDENTIAL_REVOKED: re-check
  PRE_DISCLOSURE_ACCEPTED --> CREDENTIAL_INVALID: re-check (suspended, superseded, key window)
  PRE_DISCLOSURE_ACCEPTED --> CREDENTIAL_EXPIRED: re-check
  PRE_DISCLOSURE_ACCEPTED --> CONSENT_REVOKED: holder revokes
  AUTHORIZED --> AUTHORIZATION_REVOKED: invalidated before delivery
  DELIVERY_PENDING --> AUTHORIZATION_REVOKED: release re-check fails
  DELIVERY_PENDING --> DELIVERY_EXPIRED
```

Non-terminal states before `AUTHORIZED` can also go to `CANCELLED` (holder or RP) and `EXPIRED`
(session TTL, default 30 min). The table in [10 §30.14](10-state-machines.md#3014-credential-transfer-session)
lists each of those transitions explicitly.

**Why this order.**

1. **Verify before collecting** (N1). Signature, receipt and status are checked before consent capture
   and long before biometrics. No biometric is collected for a forged, revoked or expired credential.
2. **Consent is bound to a concrete resource.** It is captured after credential selection and validation, so the
   artefact names the issuer, credential lineage, recipient, purpose and exact claim set.
3. **Single capture** produces separate liveness and match evidence ([§17](#17-transfer-time-liveness), [§18](#18-holder-matching)).
4. **Consent becomes `GRANTED` in the same transaction as `HOLDER_VERIFIED`** (invariant I5), so a relying party
   cannot obtain a grant without a live, matching holder.
5. **Re-checks at `AUTHORIZED` and at delivery release** close the time-of-check / time-of-use gap (N10).

### 15.4 Security Assertions of a Transfer

| # | Assertion | Evidence object | Produced at | Failure state |
|---|---|---|---|---|
| A | **Credential authenticity:** signed by Bank A's registered, active-at-issuance key, with a valid receipt | `SignatureVerificationResult` (evidence type `CREDENTIAL_AUTHENTICITY`) | `CREDENTIAL_SELECTED → ISSUER_SIGNATURE_VERIFIED` | `CREDENTIAL_SIGNATURE_INVALID`, `CREDENTIAL_INVALID` (SUSPECT per policy), `INCONCLUSIVE` |
| B | **Credential validity:** ACTIVE per a fresh signed status list; within validity window; not superseded; assurance ≥ `min_assurance` | Evidence type `CREDENTIAL_VALIDITY` | `ISSUER_SIGNATURE_VERIFIED → CREDENTIAL_VALIDATED`; re-checked at `AUTHORIZED` and delivery | `CREDENTIAL_REVOKED`, `CREDENTIAL_EXPIRED`, `CREDENTIAL_INVALID`, `INCONCLUSIVE`, `AUTHORIZATION_REVOKED` |
| C1 | **Presenter liveness (fresh):** a live person was present for this challenge | Evidence type `LIVENESS`, context `CREDENTIAL_PRESENTATION` | Capture evaluation | `LIVENESS_FAILED`, `INCONCLUSIVE` |
| C2 | **Holder binding:** the live presenter matches the credential subject's issuer-held reference | Evidence type `HOLDER_MATCH` (same `capture_id` as C1) | Capture evaluation, only if C1 PASS | `HOLDER_MISMATCH`, `INCONCLUSIVE` |
| D | **Consent:** holder agreed to this recipient, purpose, claims and validity | Consent artefact (`CAPTURED → GRANTED → CONSUMED`) | Consent page; granted at `HOLDER_VERIFIED` | `CONSENT_DENIED`, `CONSENT_REVOKED` |
| E | **Relying-party acceptance:** Bank B's pre-disclosure policy accepts issuer, assurance, provenance and freshness | `Decision` (type `PRE_DISCLOSURE`) | `HOLDER_VERIFIED → PRE_DISCLOSURE_ACCEPTED` | `POLICY_REJECTED` |
| F | **Presentation binding:** this result is for this RP, this nonce, this capture | Presentation receipt (platform-signed in Phase 1) | `AUTHORIZED` | — (issued only on success) |

Each assertion is a hard gate for authorization. None becomes a score adjustment.

### 15.5 Presentation Binding and Replay Resistance

A delivered credential is otherwise a bearer artefact ([00 M6](00-baseline-critique.md#c-medium-findings)).

**Rule: relying parties never accept a bare credential.** Acceptance requires a **presentation
receipt** whose audience is the accepting institution.

```json
{
  "signed": {
    "ctx": "ukyc/presentation-receipt/v1",
    "hdr": { "typ": "PresentationReceipt", "key_id": "key_platform_presbind_2026Q3", "alg": "Ed25519" },
    "payload": {
      "presentation_id": "cts_01J…",
      "audience_institution_id": "inst_01HBANKB",
      "rp_nonce": "base64url(128-bit, chosen by Bank B)",
      "purpose_code": "ACCOUNT_OPENING",
      "credential_digest": "base64url(SHA-256(JCS(credential.signed)))",
      "holder_verification": {
        "capture_id": "cap_01J…",
        "liveness_evidence_digest": "…",
        "match_evidence_digest": "…",
        "result": "PASS"
      },
      "consent_id": "cns_01J…",
      "disclosed_claims": ["legal_name", "date_of_birth"],
      "authorized_at": "2026-10-02T11:04:10Z"
    }
  },
  "sig": "base64url"
}
```

- Bank B's verifier requires `audience_institution_id == self`, a known `rp_nonce` it issued and has not
  used, and a matching `credential_digest`. A credential replayed to Bank C carries no receipt for Bank C.
- **Trust statement:** in Phase 1 this receipt is signed by the **platform** `presentation_binding`
  key ([01 §5.3](01-overview-scope-principles.md#53-trust-statement)). It is *not* an issuer signature and
  says nothing about claim truth. Phase 2 replaces it with a holder device-key signature over the same
  payload (`holder_binding.method` adds `DEVICE_KEY`).

### 15.6 Relying-Party Projection (No Status Oracle)

| Internal state(s) | Relying party sees | Holder sees |
|---|---|---|
| `REQUESTED` … `HOLDER_VERIFICATION_PENDING` | `IN_PROGRESS` | Exact state |
| `CONSENT_DENIED`, `CANCELLED`, `EXPIRED` (pre-verification) | `NOT_COMPLETED` / `coarse_reason: HOLDER_DID_NOT_COMPLETE` | Exact reason |
| `CREDENTIAL_SIGNATURE_INVALID`, `CREDENTIAL_REVOKED`, `CREDENTIAL_EXPIRED`, `CREDENTIAL_INVALID`, `INCONCLUSIVE` (pre-verification) | `NOT_COMPLETED` / `coarse_reason: HOLDER_DID_NOT_COMPLETE` | Exact reason plus guidance ("contact your issuer") |
| `LIVENESS_FAILED`, `HOLDER_MISMATCH`, `INCONCLUSIVE` (holder verification) | `NOT_COMPLETED` / `coarse_reason: HOLDER_VERIFICATION_NOT_PASSED` (a fraud signal about Bank B's own channel; reveals nothing about credential status) | Exact reason |
| `HOLDER_VERIFIED`, `PRE_DISCLOSURE_ACCEPTED` | `HOLDER_VERIFIED` plus issuer id, assurance, provenance (for its policy) | Exact |
| `POLICY_REJECTED` | `POLICY_REJECTED` plus its own reason codes | "Recipient did not accept" |
| `AUTHORIZED`, `DELIVERY_PENDING` | `AUTHORIZED` plus delivery handle | Exact |
| `DELIVERED` | `DELIVERED` plus presentation receipt | Exact |
| `CONSENT_REVOKED`, `AUTHORIZATION_REVOKED`, `DELIVERY_EXPIRED` | Same name (post-verification, no oracle concern) | Exact |

### 15.7 Re-Checks at Authorization and Release

At `PRE_DISCLOSURE_ACCEPTED → AUTHORIZED` and at delivery release (`AVAILABLE → MATERIALIZED`), inside
the transaction and reading **PostgreSQL only** (never Valkey):

1. Credential status per the latest status list for the lineage index; list age ≤ `max_status_age` (default 15 min).
2. Signing key not `REVOKED(COMPROMISED)` such that the receipt `log_seq` falls in or after the window.
3. Consent state (`GRANTED` at authorization; `CONSUMED` and not `WITHDRAWN` at release).
4. Authorization `ISSUED`, not expired, `audience == retrieving principal's institution`, purpose matches.
5. Transfer session and delivery not cancelled or expired.

Any failure moves to the specific terminal (`CREDENTIAL_REVOKED`, `CONSENT_REVOKED`,
`AUTHORIZATION_REVOKED`), and nothing is materialised.

### 15.8 Attempt Caps and Throttles

| Limit | Default | On breach |
|---|---|---|
| Holder verification attempts per transfer | 3 (every UNKNOWN attempt counts, including low-quality captures) | `INCONCLUSIVE` |
| Failed holder verifications (`LIVENESS_FAILED` or `HOLDER_MISMATCH`) per credential lineage per 24 h, across all relying parties | 5 | Platform throttle `HOLDER_VERIFICATION_LOCK` on the lineage for 24 h. The holder is notified through the issuer channel **without naming the relying party**. This is not a credential status. |
| Share-code redemptions per credential per hour | 10 | Throttle; issuer alert |
| Transfer requests per relying party per minute | Configurable | HTTP 429 |

### 15.9 Pre-Disclosure Acceptance vs Bank B's Onboarding Decision

- **Pre-disclosure acceptance** (assertion E) uses only non-sensitive metadata: issuer trusted for the
  purpose, overall and per-claim assurance ≥ required, provenance acceptable (for example no `STAND_IN`
  outside dev), holder verification PASS, credential freshness. It decides whether claims should be
  materialised at all.
- **Bank B's onboarding decision** happens after delivery, in Bank B's own Verification Session of type
  `ONBOARDING_REUSE`. It consumes a `CREDENTIAL_REUSE` evidence record (delivered claims + receipts) and
  may add Bank B's own checks (for example sanctions screening). Only on that session's `VERIFIED` does
  Bank B's Identity Block become `ACTIVE` and a Reliance Link get created ([02 §8](02-identity-blocks-and-reliance-graph.md#8-identity-block-graph)).
  On `REJECTED`, delivered claims follow Bank B's retention policy and no link is created.

### 15.10 Delivery

In-platform materialisation ([07 §22.11](07-encryption.md#2211-transfer-delivery-and-materialisation)),
lifecycle [10 §30.17](10-state-machines.md#3017-delivery). Delivery contents:

- the PortableCredential envelope (signed bytes, signature, issuance receipt)
- disclosed `{name, value, salt}` for authorised claims only
- the presentation receipt
- holder verification evidence *summaries* (results, provider class, model versions; no biometric data, no scores or distances)

Raw OVD documents are **not** delivered in Phase 1.

### 15.11 `LINK_ONLY` Purpose

For a customer who already holds a relationship at Bank B (independently KYC'd) and wants the two
institution blocks connected without re-disclosing claims:

- Same ceremony: request, engagement, selection, verification, consent, holder verification.
- `requested_claims = []`; delivery contains the credential envelope and receipts only.
- Bank B's `ONBOARDING_REUSE` session (subtype `LINK_ONLY`) links to its **existing** block
  instead of creating a new one. Policy may require a Bank-B-side attribute confirmation against its own
  records.

### 15.12 Transfer Session Record

Superset of EB p.15. Detailed columns in [11 §33](11-events-audit-data-model-cache.md#33-database-model).

| Group | Fields |
|---|---|
| Identity | `transfer_session_id` (`cts_`), `relying_institution_id`, `issuer_institution_id` (set at selection), `credential_id` (set at selection; never exposed to RP), `purpose_code`, `requested_claims[]`, `min_assurance`, `rp_nonce_digest`, `link_only` |
| Lifecycle | `state`, `version`, `requested_at`, `expires_at`, `authorized_at`, `delivered_at`, `terminal_reason_code` |
| Holder channel | `request_code_id`, `share_code_id`, `holder_session_id` |
| Assertions | `authenticity_evidence_id`, `validity_evidence_id`, `consent_id`, `capture_id`, `liveness_evidence_id`, `holder_match_evidence_id`, `pre_disclosure_decision_id`, `authorization_id`, `delivery_id`, `presentation_receipt` |
| Counters | `holder_verification_attempts` |
| Versions | `rp_policy_version`, `verifier_version`, `thresholds_version` |

## 16. Initial Liveness

**Question answered:** was a live person present during Bank A's original KYC, and does that person
match the identity document?

| Aspect | Design |
|---|---|
| Where | Bank A's `ONBOARDING_FULL` Verification Session, stage `LIVENESS_PENDING` ([10 §30.4](10-state-machines.md#304-verification-session)) |
| Capture | Challenge-bound capture issued by the platform (same mechanism as §17) in Bank A's onboarding channel |
| Evidence produced | `LIVENESS` (context `INITIAL_KYC`) and `IDENTITY_MATCH` (method `LIVE_TO_OVD_PHOTO_1TO1`: live capture vs the photo from the verified OVD source), sharing `capture_id` |
| Optional evidence | `BIOMETRIC_AUTH` from the UIDAI-like stand-in (a yes/no authentication response, signed, echoing `txn_id`) |
| Provider | Stand-in in Phase 1A; engine adapter (`UNVALIDATED_MODEL`) available behind a flag ([05](05-liveness-engine-integration.md)) |
| Holder biometric reference | If the customer gives explicit **reuse-enrollment consent**, a template derived from the **live capture** is enrolled as a Holder Biometric Reference under Bank A's `biometric` KEK ([10 §30.10](10-state-machines.md#3010-holder-biometric-reference)). Never derived from an Aadhaar-sourced photo (**requires legal review (Phase 6)**). Without consent, no reference is kept, and credentials from that session carry no `holder_binding` and cannot be presented. |
| Historical nature | The evidence is immutable and `consumed_by` the session. It is summarised in the PortableCredential as `initial_liveness`. It **never** satisfies transfer-time holder verification ([ADR-006](adr/ADR-006-separate-initial-and-transfer-liveness.md)). |
| Failure | FAIL is a hard gate: the session goes to `DECISION_MADE` with `NOT_SCORED`, then `REJECTED`. UNKNOWN is retried within the attempt cap, then `INSUFFICIENT_EVIDENCE` per policy ([09](09-scoring-and-policy-boundaries.md)). |

## 17. Transfer-Time Liveness

**Question answered:** is a live person present *now*, for *this* presentation?

### 17.1 Challenge

Issued at `CONSENT_CAPTURED → HOLDER_VERIFICATION_PENDING`, stored in PostgreSQL, single-use:

```json
{
  "challenge_id": "chl_01J…",
  "transfer_session_id": "cts_01J…",
  "server_nonce": "base64url(128-bit)",
  "visual_code": "4K7Q",
  "active_sequence": ["TURN_LEFT", "BLINK", "TURN_RIGHT"],
  "consent_artefact_digest": "base64url",
  "issued_at": "…",
  "respond_by": "issued_at + 120s",
  "min_capture_ms": 3000,
  "max_capture_ms": 15000
}
```

- The holder page renders `visual_code` on screen during capture and instructs the active sequence.
- The capture upload carries `challenge_id`, `server_nonce` and a SHA-256 capture digest.
- **Rejections before evaluation:** duplicate capture digest, a challenge already consumed or expired, or duration outside bounds.
- Binding `consent_artefact_digest` into the challenge ties consent to this capture (C5 control).

### 17.2 Evaluation and Evidence

- The core calls the provider's liveness evaluation with capture and challenge ([05 §19.2](05-liveness-engine-integration.md#192-provider-contract-v1)).
- The provider must report whether the challenge was observed, a single-face-throughout assertion, a face track id, and a frames-evaluated digest.
- The core applies `thresholds_version` to the returned signals to produce `LIVENESS` evidence {PASS | FAIL | UNKNOWN} with context `CREDENTIAL_PRESENTATION`.
- **Freshness:** the evidence is valid only for this transfer session, `consumed_by` it at `AUTHORIZED`, and never reusable.
- **Provenance:** every Phase 1 result is `STAND_IN` or `UNVALIDATED_MODEL`. Injection-attack detection (virtual cameras, emulators, real-time face swap) is **not** provided in Phase 1 and is scheduled for Phase 3–4 ([14 §40](14-threat-and-privacy-model.md#40-threat-model)).
- Capture material (C7) is destroyed after evaluation.

## 18. Holder Matching

### 18.1 Reference and Method

| Aspect | Design |
|---|---|
| Question | Does the live presenter from capture `cap_X` correspond to the subject of credential `crd_Y`? |
| Method (Phase 1) | `ISSUER_ENROLLED_FACE_1TO1` |
| Reference | The issuer's Holder Biometric Reference for the credential's block version. It is resolved **inside the platform matcher context** from credential → IssuerCredentialRecord → block → reference. The relying party never sees any of these identifiers. |
| Matching | Stateless 1:1 comparison. The core unwraps the reference template (`HOLDER_MATCH` purpose, [07 §22.7](07-encryption.md#227-decryption-authorization)) and sends `{probe capture, reference template}` to the provider per call. Nothing persists in the provider. **Never 1:N.** |
| Runs only if | Liveness evidence for the same `capture_id` is `PASS`. Matching a spoof would turn the matcher into an oracle for "does this media resemble the subject". |
| Output to core | Similarity signal plus quality and provenance. The core applies `thresholds_version` to produce `HOLDER_MATCH` evidence {PASS \| FAIL \| UNKNOWN}. |
| Output to relying party | Result class only, via projection and delivery summary. **No distance or similarity value ever leaves the core.** |
| Issuer visibility | Bank A is not told that its reference was used, or by whom. The access is audited in the platform's own chain under the issuer tenant with `purpose_of_use=HOLDER_MATCH`, with the relying party recorded only in the platform tenant's chain. |
| Reference unavailable | Reference `EXPIRED`, `REVOKED` or `DESTROYED` → `HOLDER_MATCH` evidence `UNKNOWN(reason=HOLDER_REFERENCE_UNAVAILABLE)` → transfer `INCONCLUSIVE`; the holder is advised to refresh with the issuer. |
| Phase 2 | Adds `DEVICE_KEY` (per-credential WebAuthn key signing the presentation nonce), required **together with** face match for `AL3`. |

### 18.2 Outcome Matrix

| Liveness (same capture) | Holder match | Transfer transition | Relying party sees | Notes |
|---|---|---|---|---|
| PASS | PASS | `HOLDER_VERIFICATION_PENDING → HOLDER_VERIFIED`; consent → `GRANTED` | `HOLDER_VERIFIED` | Both evidence records reference `capture_id` and `challenge_id`. |
| PASS | FAIL | `→ HOLDER_MISMATCH` (terminal) | `NOT_COMPLETED / HOLDER_VERIFICATION_NOT_PASSED` | Counts toward the lineage throttle. Flow E in [13](13-end-to-end-flows.md#flow-e-holder-mismatch). |
| PASS | UNKNOWN | Retry (new challenge) if attempts < cap, else `→ INCONCLUSIVE` | `IN_PROGRESS`, then `NOT_COMPLETED` | Never treated as PASS or FAIL. |
| FAIL | *not run* | `→ LIVENESS_FAILED` (terminal) | `NOT_COMPLETED / HOLDER_VERIFICATION_NOT_PASSED` | No match evidence is created. |
| UNKNOWN | *not run* | Retry if attempts < cap, else `→ INCONCLUSIVE` | `IN_PROGRESS`, then `NOT_COMPLETED` | — |

**Example from the Master Prompt:** a valid credential for Person A presented by live Person B yields
liveness PASS, holder match FAIL, and `HOLDER_MISMATCH`. Two evidence records, two audit records, one
terminal state, no delivery.
