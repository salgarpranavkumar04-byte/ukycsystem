# uKYC Phase 1 — Consent, Authorization and Revocation

> **Status:** Accepted 2026-09-16 — implementation baseline; Phase 1B (tenant authentication and authorization kernel in Phase 1A). See [README](README.md).
> FSMs: [30.15 Consent](10-state-machines.md#3015-consent), [30.16 Authorization](10-state-machines.md#3016-authorization),
> [30.13 Credential](10-state-machines.md#3013-credential).

## 23. Consent

### 23.1 Principle

Consent is **not** a boolean, not a global flag, and not something a relying party asserts on the
holder's behalf ([00 C5](00-baseline-critique.md#a-critical-findings)). It is a scoped, single-use,
auditable **artefact**:

- captured on a platform-rendered page,
- granted only when the same transfer's live holder verification passes,
- consumed exactly once.

### 23.2 Consent Types

| `consent_type` | Captured at | Controller context | Lifecycle subset |
|---|---|---|---|
| `TRANSFER_DISCLOSURE` | Holder channel during a Credential Transfer Session | Holder → recipient (Bank B), provider (Bank A) | Full: `REQUESTED → CAPTURED → GRANTED → CONSUMED → WITHDRAWN`, plus `DENIED`, `EXPIRED`, `REVOKED` |
| `BIOMETRIC_REUSE_ENROLLMENT` | Bank A onboarding (initial KYC) | Holder → Bank A | Recorded as `GRANTED` by the institution → `REVOKED \| EXPIRED` (revocation destroys the Holder Biometric Reference) |
| `SOURCE_DOCUMENT_FETCH` | Bank A onboarding (DigiLocker-like pull) | Holder → Bank A, provider = document source | Recorded as `GRANTED` → `CONSUMED \| REVOKED \| EXPIRED` |
| `BIOMETRIC_AUTH` | Bank A onboarding (UIDAI-like) | Holder → Bank A | Recorded as `GRANTED` → `CONSUMED \| REVOKED \| EXPIRED` |

Phase 1 capture channels for onboarding consents are institution-asserted (Bank A's own onboarding
channel), which is the institution's existing responsibility. Only `TRANSFER_DISCLOSURE` crosses
institutions, and it gets the stronger binding below.

### 23.3 Consent Artefact (`TRANSFER_DISCLOSURE`)

Field model inspired by the Account Aggregator consent artefact (provider, recipient, purpose, data
scope, frequency, expiry), adapted to credential reuse. Adopting any external standard is an open
decision ([16 §47](16-phase-boundaries-and-roadmap.md#47-open-decisions)).

| Field | Required tuple element (Master Prompt) | Notes |
|---|---|---|
| `consent_id` (`cns_`), `artefact_version` | `audit_reference` | Immutable once `CAPTURED`; changes require a new consent. |
| `subject_binding` | `subject` | `{transfer_session_id, holder_session_id, capture_challenge_id}`. The natural person is proven by holder verification, not by an identifier. |
| `requester_institution_id` | `requester` | Phase 1: equals the recipient. The field is kept for future intermediaries. |
| `recipient_institution_id` | `recipient` | Bank B. Rendered by display name from the registry, not RP-supplied text. |
| `data_provider_institution_id` | — (added) | Bank A (issuer of the selected credential). |
| `purpose_code`, `purpose_text_ref` | `purpose` | Enumerated purpose codes (`ACCOUNT_OPENING`, `LOAN_ORIGINATION`, `INSURANCE_ONBOARDING`, `LINK_EXISTING_RELATIONSHIP`); text comes from the platform catalogue, never from the RP. |
| `resource` | `resource` | `{credential_lineage_id, credential_id, issuer_institution_id}` |
| `scope.claims[]` | `scope` | Exact claim names to be disclosed (⊆ requested ∩ available); empty for `LINK_ONLY`. |
| `scope.derived` | `scope` | `["HOLDER_VERIFICATION_RESULT", "ASSURANCE_METADATA"]` |
| `action` | `action` | `MATERIALIZE_CLAIMS` \| `LINK_ONLY` |
| `frequency` | — | `ONE_TIME` (Phase 1 only) |
| `valid_from`, `valid_until` | `valid_from`, `valid_until` | `valid_until` ≤ transfer session expiry. |
| `recipient_retention_statement_ref` | — | Recipient's declared retention basis (catalogue entry; **requires legal review (Phase 6)**). |
| `policy_reference` | `policy_reference` | `{consent_template_version, rp_policy_version}` |
| `revocable` | `revocable` | `true` until `CONSUMED`; after that, withdrawal is available (see §23.6). |
| `rendered_text_digest`, `locale` | — | SHA-256 of the exact text shown. |
| `captured_via` | — | `PLATFORM_HOLDER_PAGE` |
| `rp_nonce_digest` | — | Binds the consent to Bank B's request. |
| `audit_reference` | `audit_reference` | Audit record ids for capture, grant, consumption, withdrawal. |

### 23.4 Capture and Binding

```mermaid
sequenceDiagram
  autonumber
  participant H as Holder (platform page)
  participant HC as Holder channel
  participant CTS as Transfer orchestrator
  participant CNS as Consent service
  participant PG as PostgreSQL
  CTS->>CNS: create REQUESTED artefact (after CREDENTIAL_VALIDATED)
  HC->>H: render catalogue text (recipient, provider, purpose, claims, expiry)
  H->>HC: confirm (or decline)
  HC->>CNS: capture {consent_id, rendered_text_digest, holder_session}
  CNS->>PG: consent REQUESTED → CAPTURED and transfer → CONSENT_CAPTURED (one tx)
  CTS->>PG: issue challenge with consent_artefact_digest
  Note over CTS,PG: capture + liveness + 1:1 match (single capture)
  CTS->>PG: transfer HOLDER_VERIFICATION_PENDING → HOLDER_VERIFIED<br/>consent CAPTURED → GRANTED (same tx, guard: challenge.consent_artefact_digest matches)
  CTS->>PG: at AUTHORIZED: consent GRANTED → CONSUMED
```

**Binding guarantees.**

- **B1:** consent text is chosen and rendered by the platform, so an RP cannot show text X and record Y.
- **B2:** the challenge embeds `consent_artefact_digest`, so a capture cannot be reused for another consent.
- **B3:** `GRANTED` requires `HOLDER_VERIFIED` for the same transfer in the same transaction (invariant I5).
- **B4:** `CONSUMED` happens exactly once, at `AUTHORIZED`.
- **B5:** the page sends `Content-Security-Policy: frame-ancestors 'none'` and an anti-CSRF token, and the holder session is bound to the request code, so the page cannot be embedded by an RP.

**Trust note.** Holder-signed consent (WebAuthn) is Phase 2. Until then, consent authenticity relies on
the platform ([01 §5.3](01-overview-scope-principles.md#53-trust-statement)).

### 23.5 Consent Threat Analysis

| Threat | Attack | Control | Test |
|---|---|---|---|
| **Forged consent** | RP records consent without the holder | No RP consent endpoint; capture only on the platform page; `GRANTED` requires holder verification of the same transfer | API negative test: RP principal cannot call capture; grant without `HOLDER_VERIFIED` rejected by guard |
| **Replay** | Reuse a granted consent in another transfer | `subject_binding.transfer_session_id`, single-use `CONSUMED`, unique `(consent_id)` per authorization | Second authorization with the same consent → `CONFLICT` |
| **Expired consent** | Use after `valid_until` | Guard at grant, authorization and release (PostgreSQL `now()`) | Clock-advance test → `EXPIRED`, transfer `EXPIRED` |
| **Purpose mismatch** | RP uses delivered claims for another purpose | Purpose fixed in artefact, authorization and presentation receipt; recipient's use is audited in their own records | Reuse onboarding with a different purpose → `CREDENTIAL_REUSE_INTAKE` FAIL |
| **Recipient mismatch** | Another institution retrieves the delivery | Authorization `audience_institution_id` checked at release against the retrieving principal | Bank C principal retrieval → 404 |
| **Scope escalation** | RP retrieves more claims than consented | `disclosed_claims = consent.scope.claims`; materialisation decrypts only those; commitments for others are never opened | Request with extra claim name → ignored; audit shows exact set |
| **Revocation during transfer** | Holder revokes after capture but before authorization | `CAPTURED/GRANTED → REVOKED` moves transfer → `CONSENT_REVOKED`; re-check at `AUTHORIZED` | Revoke between `HOLDER_VERIFIED` and authorization → no authorization |
| **Withdrawal before release** | Holder withdraws after `CONSUMED` but before materialisation | Release guard checks `consent != WITHDRAWN` → delivery `REVOKED`, transfer `AUTHORIZATION_REVOKED` | Withdraw during `DELIVERY_PENDING` → no materialisation |
| **Consent fatigue / dark patterns** | RP pressures holders | Platform-owned text catalogue; explicit decline button with equal prominence | UX review (Phase 2) |
| **Clickjacking / phishing clone** | Embedded or cloned consent page | CSP `frame-ancestors 'none'`; holder page on the platform origin only; request codes are useless outside it | Security headers test |

### 23.6 Withdrawal After Consumption

`CONSUMED → WITHDRAWN` (holder, via holder channel after verifying with a new holder session):

- **No new delivery:** any `AVAILABLE` delivery for that authorization → `REVOKED`.
- **Reliance link** for that basis → `RETENTION_ONLY`: the link receives no more notices, and the relier keeps its record.
- **Recipient notified** via a notice (`CONSENT_WITHDRAWN`).
- **Already-materialised claims** stay under the recipient's own legal retention obligations. uKYC cannot and does not claim to erase them (**requires legal review (Phase 6)** for DPDP withdrawal vs regulatory retention).

## 24. Authorization

### 24.1 Principals and Authentication

| Principal | Credential (Phase 1) | Storage | Scope |
|---|---|---|---|
| Tenant API client | API key `ukyc_live_…` (256-bit), `Authorization: Bearer` | Argon2id hash + prefix; rotation with overlap | One tenant / institution; role set: `onboarding`, `reviewer`, `issuer_admin`, `relier`, `audit_reader` |
| Holder session | Opaque 256-bit token in `HttpOnly; Secure; SameSite=Strict` cookie | SHA-256 hash in `holder_sessions` | One transfer session; scopes grow: `ENGAGED` → `SELECTED` → `VERIFIED_HOLDER` |
| Governance admin | Admin API key + `trustctl` operations | Hash | Platform trust registry |
| Platform service identity | mTLS client certificate (dev CA) | — | Named service (`delivery`, `router`, `issuance`, `transfer`) |
| Signing agent / trust signer | mTLS server identity | — | Accept requests only from core |
| Provider | mTLS / service token; response signing key | — | Provider contract only |

Full OAuth2 / OIDC for tenants is Phase 2 (roadmap). `Idempotency-Key` is required on every mutating
tenant endpoint from Phase 1A.

### 24.2 Model

- **Deny by default.** Each handler calls `authz.Decide(principal, action, resource, context)`, implemented as a static Go rule table (tested exhaustively).
- **Resource ownership.** Every repository query is tenant-scoped (`WHERE tenant_id = $principal_tenant`). Cross-tenant ids return **`404 NOT_FOUND`**, identical to non-existent ids (no existence oracle). PostgreSQL Row-Level Security is added in Phase 2 as defence in depth.
- **Domain guards** (FSM preconditions) are a separate, second enforcement layer. An authorised action can still be an illegal transition.
- **Capabilities.** Institution flags `can_issue` and `can_rely` are checked from PostgreSQL (registry projection) on each relevant action.

### 24.3 Authorization Matrix

`O` = own resources only; `—` = denied. Holder permissions apply only within the bound transfer session.

| Action | Bank A (issuer) | Bank B (relier) | Holder | Governance admin | Platform service |
|---|---|---|---|---|---|
| Create / read own verification session, submit checks | O | O | — | — | orchestrator |
| Resolve manual review | O (`reviewer`) | O (`reviewer`) | — | — | — |
| Read own OVD record / claims (`CDD_REVIEW`) | O (`reviewer`) | O (`reviewer`) | — | — | — |
| Read own Identity Block; suspend / close / revoke | O | O | — | — | cascades |
| Request issuance; read own credentials; suspend / revoke | O (`issuer_admin`, requires `can_issue`) | O (if `can_issue`) | — | — | issuance |
| Issue holder share code for own credential | O | — | — | — | — |
| Create transfer request (claims, purpose) | — | O (requires `can_rely`) | — | — | — |
| Read transfer projection | — | O (projection per [04 §15.6](04-credential-and-presentation.md#156-relying-party-projection-no-status-oracle)) | Own session (full) | — | transfer |
| Redeem request code / share code | — | — | ✔ | — | — |
| View consent text; capture / decline consent | — | — | ✔ | — | — |
| Obtain challenge; upload capture | — | — | ✔ (scope `SELECTED`, consent `CAPTURED`) | — | — |
| Unwrap issuer biometric reference (`HOLDER_MATCH`) | — | — | — | — | transfer (guarded) |
| Unwrap issuer disclosures (`MATERIALIZATION`) | — | — | — | — | delivery (guarded) |
| Retrieve materialised delivery | — | O (audience) | — | — | — |
| Create reliance link | — | — (side effect only) | — | — | reuse onboarding |
| Read / suspend / revoke / reinstate own reliance links | — | O | — | trust ops (suspend/revoke on incident) | router (notices) |
| Challenge a link ("not me") | — | — | ✔ (scope `VERIFIED_HOLDER`) | — | — |
| Withdraw consumed consent | — | — | ✔ (new verified holder session) | — | — |
| Read own notices | O | O | — | — | — |
| Read own audit checkpoints / export own audit | O (`audit_reader`) | O | — | Platform tenant | — |
| Register institution; approve key; declare compromise | co-sign own actions | co-sign own actions | — | ✔ | trust signer |
| Read trust registry snapshot, checkpoints, status lists | ✔ | ✔ | — | ✔ | ✔ |
| List other institutions' blocks, links, relationships | — | — | — | — | — (**no such endpoint**) |

### 24.4 Disclosure Matrix ("Who Knows What")

| Information | Issuer (A) | Relier (B) | Holder | Platform ops | Other institutions |
|---|---|---|---|---|---|
| Claim values | Own | Only disclosed claims, after delivery | Own (via issuer; not re-shown in Phase 1) | Operator-level access (trust statement) | — |
| Biometric template | Encrypted own | — | — | Operator-level | — |
| Similarity / liveness values | — | — | — | Internal evidence only | — |
| Holder verification result | — (not told) | Result class after `HOLDER_VERIFIED` | Yes | Yes | — |
| That a share code was issued | Yes | — | Yes | Yes | — |
| That a transfer to B happened | **No** | Yes | Yes | Yes | — |
| Credential status (point in time) | Yes | Via status list (anonymous fetch) | Yes (via page) | Yes | Via public status list only if they hold the index |
| Reliance links | **No** | Own | Own consents' links | Yes | — |
| Score / tier / decision at A | Yes | **No** | — | Yes | — |
| Bank B's onboarding decision | **No** | Yes | Outcome (via B) | Yes | — |
| Audit trail | Own tenant chain | Own tenant chain | — | Platform chain + all | — |

### 24.5 Authorization Record (Transfer)

| Field | Notes |
|---|---|
| `authorization_id` (`athz_`) | — |
| `transfer_session_id`, `consent_id` | Unique pair |
| `audience_institution_id` | = relier |
| `purpose_code`, `action` | From consent |
| `disclosed_claims[]` | = `consent.scope.claims` |
| `credential_digest` | Binds to exact credential |
| `issued_at`, `expires_at` | Default 24 h |
| `max_materializations` | 1 |
| `status` | `ISSUED → EXERCISED \| EXPIRED \| INVALIDATED` |
| `invalidation_reason` | `CREDENTIAL_REVOKED`, `CONSENT_WITHDRAWN`, `KEY_COMPROMISED`, `INSTITUTION_SUSPENDED` |

### 24.6 Holder Session Rules

| Rule | Value |
|---|---|
| Token entropy / storage | 256-bit random; SHA-256 at rest |
| TTL | 30 min idle, bounded by transfer `expires_at` |
| Binding | Created on request-code redemption → bound to one transfer session; share-code redemption binds the credential; cannot switch sessions |
| Scope escalation | `ENGAGED` (view request) → `SELECTED` (consent, capture) → `VERIFIED_HOLDER` (after `HOLDER_VERIFIED`: view own consent, challenge link, withdraw) |
| Rate limits | Code redemption 5 attempts per code, 20 per IP per minute; capture uploads 3 per transfer |
| Headers | CSP `default-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` |

### 24.7 Enforcement Points

| EP | Where | Checks |
|---|---|---|
| EP1 | `POST /credential-transfer-sessions` | RP principal; institution `can_rely`, `ACTIVE`; purpose code allowed for RP; idempotency |
| EP2 | Share-code redemption | Code unexpired and unused; issuer `can_issue`; credential exists; not throttled; holder session `ENGAGED` |
| EP3 | Consent capture | Holder session `SELECTED`; transfer `CREDENTIAL_VALIDATED`; rendered text digest matches catalogue |
| EP4 | Biometric reference unwrap | Transfer `HOLDER_VERIFICATION_PENDING`; consent `CAPTURED`; challenge unconsumed; reference `ACTIVE` |
| EP5 | Authorization issue | Consent `GRANTED`; re-checks ([04 §15.7](04-credential-and-presentation.md#157-re-checks-at-authorization-and-release)) |
| EP6 | Delivery release | Authorization `ISSUED` and unexpired; audience match; consent `CONSUMED` not `WITHDRAWN`; credential and key re-checks |
| EP7 | Relier data access | Delivery `MATERIALIZED`; principal institution = audience; role `relier` |
| EP8 | Link reads | Owner tenant only |
| EP9 | Registry writes | Governance and co-signatures ([06 §21.4](06-signatures-trust-registry-keys.md#214-registration-and-activation-procedure)) |

## 25. Revocation

### 25.1 Revocation and Expiry by Object

| Object | Revoked / suspended by | Meaning | Checked at | Propagation |
|---|---|---|---|---|
| **Credential** | Issuer (`issuer_admin`); cascades from block | No longer usable for new presentations; history intact | Transfer validation, authorization, release ([04 §15.7](04-credential-and-presentation.md#157-re-checks-at-authorization-and-release)) | Status list; notices to reliers |
| **Credential suspension** | Issuer | Temporarily unusable; reversible | Same | Status list (2-bit) |
| **Credential expiry** | Time (`valid_until`) | Unusable | Same (time comparison) | Not in list (in signed payload) |
| **OVD Record** (`SOURCE_REVOKED`) | Institution on source notice | Document no longer valid for reliance | Future sessions; CDD refresh | Material change → credential revoke |
| **Identity Block** | Owning institution | See cascade table [02 §7.4](02-identity-blocks-and-reliance-graph.md#74-lifecycle-and-cascades) | Issuance; holder match (reference suspended) | Credentials + notices |
| **Holder Biometric Reference** | Holder (revokes enrollment consent), institution, max age | Holder match unavailable | Holder verification | Transfer `INCONCLUSIVE` |
| **Reliance Link** | Relier, trust ops | Relationship cannot be relied on | Relier's own processes; router stops notices | — |
| **Signing key** | Institution admin, governance | New signatures invalid; historical by log window | Verifier V8–V9 | Registry entries; compromise notices |
| **Institution** | Governance | `can_issue` / `can_rely` removed | Every action; verifier V4 | Registry entries |
| **Consent** | Holder (`REVOKED` before use, `WITHDRAWN` after) | Authorization can no longer be relied on | Grant, authorization, release | Link `RETENTION_ONLY`; notice |
| **Authorization** | System on invalidation | Delivery cannot proceed | Release | Transfer `AUTHORIZATION_REVOKED` |
| **Transfer session** | Holder / RP (`CANCELLED`), time (`EXPIRED`) | Closed | All holder and RP actions | Consent `REVOKED` / `EXPIRED` |
| **Share / request code** | Issuer / RP, time | Unusable | Redemption | — |

### 25.2 Credential Status Mechanism

**Source of truth.** Append-only `credential_status_events` in PostgreSQL
(`ACTIVE`, `SUSPENDED`, `REINSTATED`, `REVOKED`, `SUPERSEDED`, with reason codes). The `credentials`
status column is a projection.

**Distribution.** Issuer-signed **bitstring status lists** ([ADR-019](adr/ADR-019-issuance-receipts-and-signed-status-lists.md)):

```json
{
  "signed": {
    "ctx": "ukyc/status-list/v1",
    "hdr": { "typ": "StatusList", "issuer_institution_id": "inst_01HBANKA", "key_id": "key_01HBANKA_SS_2026A", "alg": "Ed25519" },
    "payload": {
      "list_id": "sl_01HBANKA_2026_09",
      "list_version": 1873,
      "bits_per_entry": 2,
      "size": 131072,
      "encoding": "gzip+base64url",
      "bits": "H4sIA…",
      "published_at": "2026-10-02T11:00:00Z",
      "next_publication_by": "2026-10-02T11:15:00Z"
    }
  },
  "sig": "base64url"
}
```

| Rule | Value |
|---|---|
| Encoding | 2 bits per entry: `00` ACTIVE, `01` SUSPENDED, `10` REVOKED, `11` SUPERSEDED |
| Size | ≥ 131,072 entries per list (herd privacy); new list when 80% allocated |
| Index allocation | Uniformly random unused index at issuance (no ordering leakage) |
| Publication | Within 5 min of a status event batch, and at least every 15 min (heartbeat) so freshness bounds work |
| Registry anchoring | `STATUS_LIST_PUBLISHED{list_id, list_version, list_digest}` entry |
| Retrieval | `GET /api/v1/trust/status-lists/{issuer_institution_id}/{list_id}`: full list, so the index checked is never revealed |
| Freshness bound | `max_status_age` 15 min (configurable per relier policy, ≤ 60 min) |
| Stale or unavailable | `CREDENTIAL_VALIDITY = UNKNOWN(TRUST_DATA_STALE)` → retry within transfer TTL → `INCONCLUSIVE` |
| Verification | Status-list signature by an issuer `status_signing` key valid at the list's registry `log_seq`; `list_version` monotonic per relier (rollback rejected) |

**Phase 1B implementation notes (Sprint 1.5 batch 5)** (`internal/domain/credential`,
`internal/domain/trust/statuslists.go`, migration 000023).

- **Status changes.** An issuer suspends (`INVESTIGATION`, `HOLDER_REQUEST`), reinstates (past validity:
  `EXPIRED` instead) and revokes (`ISSUER_REVOKED`, `KEY_COMPROMISE_REISSUED`, `HOLDER_REFERENCE_REVOKED`,
  `ADMINISTRATIVE`). The block's reasons (`BLOCK_SUSPENDED`, `BLOCK_REVOKED`, `MATERIAL_CHANGE`) are given
  by its cascade alone. `HOLDER_REFERENCE_REVOKED` is also given by the enrollment consent's cascade
  (10 §30.10, batch 8). Each change is one unit: the event, the projection and the list marked dirty.
  Expiry is recorded by a sweep and does not mark the list.
- **Block cascades (02 §7.4).**
  - Suspension suspends ACTIVE credentials under the block's `suspension_id`; reinstatement restores
    exactly those, so an issuer's own suspension survives it.
  - Revocation revokes every credential.
  - A version with a material change revokes those that commit to the old claims.
  - Closure leaves credentials to run out, and archive is refused while one is live.
  - Purge shreds disclosure keys and keeps signed bytes and receipts.
- **List bits.** Each entry is the credential's latest non-expiry status event. Expiry is not a list status,
  because the signed validity already says it.
- **Publication.**
  - A list is published when it is dirty, has never been published, or is within a third of its
    heartbeat (15 min) of its promised `next_publication_by`.
  - It is signed in the bank's agent by its ACTIVE `status_signing` key, and the signature is checked
    under the registry's key.
  - It is anchored in one unit with its stored version.
  - A status change while a version is signed leaves the list dirty for the next run. A list that cannot
    be published waits 5 min.
- **Anchoring.** The registry anchors `STATUS_LIST_PUBLISHED` only for a well-formed list:
  - signed by the issuer's ACTIVE `status_signing` key;
  - newer than the version last anchored;
  - from an issuer that is ACTIVE or SUSPENDED. A suspended issuer's revocations must still flow; a
    revoked one's keys are revoked with it.
  - The same bytes return the same entry.
  - The entry adds `key_id` to §21.2's fields, so the log names the key behind each list.
  - The projection re-checks all of it except the list's signature, which is not in the log.

### 25.3 Point-of-Reuse Checks

Revocation is checked at the point of reuse three times: at validation, at authorization, and at release
([04 §15.7](04-credential-and-presentation.md#157-re-checks-at-authorization-and-release)). Each check
reads the latest list version **pointer** from PostgreSQL. A cached list body may be used only if its
`(list_id, list_version)` equals that pointer.

### 25.4 Cache Rule

| May be cached (Valkey) | Must never be cached as authority |
|---|---|
| Status-list **bodies**, keyed by `(list_id, list_version)`; immutable content | "Latest list version" pointer |
| Registry entry bodies, keyed by `log_seq` | Key status, institution status |
| Public keys, keyed by `key_id` (immutable) | Consent state, authorization state, nonce or challenge use, idempotency records |

### 25.5 Revocation Reason Vocabulary

| Object | Reason codes |
|---|---|
| Credential | `ISSUER_REVOKED`, `MATERIAL_CHANGE`, `BLOCK_REVOKED`, `KEY_COMPROMISE_REISSUED`, `HOLDER_REFERENCE_REVOKED`, `ADMINISTRATIVE` |
| Credential suspension | `INVESTIGATION`, `BLOCK_SUSPENDED`, `HOLDER_REQUEST` |
| Signing key | `SUPERSEDED`, `COMPROMISED`, `INSTITUTION_REVOKED`, `ADMINISTRATIVE` |
| Reliance link | `CHALLENGED`, `UPSTREAM_REVOKED`, `FALSE_LINK_CONFIRMED`, `RELIER_DECISION`, `CONSENT_WITHDRAWN` |
| Consent | `HOLDER_REVOKED`, `HOLDER_WITHDRAWN`, `SESSION_CANCELLED`, `SESSION_EXPIRED`, `SESSION_FAILED` |

### 25.6 Propagation Targets (unmeasured; verified in Phase 6)

| Event → effect | Target |
|---|---|
| Issuer revokes → new presentations fail validation | ≤ 5 min + `max_status_age` |
| Issuer revokes → in-flight authorization or release blocked | Immediate (PostgreSQL re-check uses latest status event before list publication for the issuer's own platform; relier verifier uses list) |
| Issuer revokes → reliers notified | ≤ 5 min (router consumer lag) |
| Key compromise declared → verifier rejects or suspects | Next snapshot (≤ 60 s checkpoint interval + `max_snapshot_age`) |

**Note on "immediate".** Inside the single Phase 1 deployment, the release re-check reads
`credential_status_events` directly. This is stronger than list freshness, and it is legitimate because
the release happens on the platform that also hosts the issuer's authoritative status. In Phase 5
(separate nodes) only the list is available; the ≤ 5 min + `max_status_age` bound then applies.
