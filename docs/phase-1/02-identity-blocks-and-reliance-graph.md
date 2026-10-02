# uKYC Phase 1 — Identity Blocks and the Reliance Graph

> **Status:** Accepted 2026-09-16 — implementation baseline; Identity Block in Phase 1A; reliance links in Phase 1B. See [README](README.md).
> Related: [ADR-003](adr/ADR-003-separate-identity-block-and-credential.md), [ADR-004](adr/ADR-004-identity-block-graph-not-global-record.md),
> [ADR-005](adr/ADR-005-non-transitive-relationships.md), [ADR-021](adr/ADR-021-relier-owned-presentation-derived-links.md).

**Product owner requirement (A1, EB p.5):** one block in each institution for a person, connected to each
other for that person; each institution is solely responsible for its own block and for updating and
maintaining CDD. This package implements exactly that. The baseline's central "Identity Network"
layer is removed: connections are edges between institution-owned blocks, held by the platform, with
asymmetric visibility.

## 7. Identity Block Architecture

### 7.1 Definition

An **Identity Block** is the owning institution's versioned, encrypted identity anchor and verified
claim set for one customer. It is **not** a credential ([ADR-003](adr/ADR-003-separate-identity-block-and-credential.md)),
not a document store, not a biometric store, and never a cross-institution record.

| Concept | Identity Block | Credential |
|---|---|---|
| Answers | "What does *this institution* currently hold as verified about its customer?" | "What did the issuer verify, when, how, and does it vouch for it portably?" |
| Owner | Owning institution | Issuing institution |
| Changes | New immutable version on CDD refresh | Never; re-issued as a new credential |
| Leaves the institution | Never | Only via a consented transfer |
| Signed | No | Yes |

### 7.2 Contents

**`identity_blocks`** (one row per customer per institution)

| Field | Stored as | Notes |
|---|---|---|
| `block_id` (`ib_`) | UUIDv7 | Never placed in a PortableCredential. |
| `tenant_id`, `institution_id` | UUID | Owner. |
| `subject_reference` | Random, institution-scoped | Not derived from any national identifier. |
| `status`, `version` (row concurrency) | enum, int | FSM [30.9](10-state-machines.md#309-identity-block). |
| `current_version_no` | int | Points to the latest immutable version. |
| `cdd_due_at` | timestamptz | Next periodic CDD refresh due (institution policy; **requires legal review (Phase 6)** for periods). |
| `cdd_risk_category` | enum, **institution-internal** | Never exported, never in credentials or links. |
| `lookup_index` | HMAC-SHA-256 under an **institution-scoped** index key over normalised name + DOB + primary OVD type and number (NFKC-folded, case- and separator-insensitive). Stand-in documents carry a fixture subject token instead of name and DOB, and the token is part of the input | Only for the institution's own duplicate detection and sanctions/PEP screening. Keys differ per institution, so values are **not comparable across institutions**. Explicitly not a cross-institution blind index (Phase 5). |
| `created_from_session_id` | FK | Provenance. |
| `origin` | `DIRECT_ONBOARDING` \| `ONBOARDING_REUSE` | How the block came to exist (`LINK_ONLY` sessions link an existing block and never create one). |
| `suspension_id` | UUID | The suspension in force. A reinstate, close or revoke cascade names it, so dependents reverse exactly what that suspension did. |
| `lifecycle_reason` | reason code | Why the last institution-initiated lifecycle change happened. |
| `closed_at`, `revoked_at`, `archived_at`, `retention_until`, `purged_at` | timestamptz | Lifecycle. `retention_until` is set on close or revoke from the institution's retention period (**requires legal review (Phase 6)**). |

**`identity_block_versions`** (immutable, append-only)

| Field | Stored as | Notes |
|---|---|---|
| `block_id`, `version_no` | PK | — |
| `claims_ct` | AES-256-GCM envelope (C3) under the owner's `pii` KEK | Claim values: `legal_name`, `date_of_birth`, `address`, `ovd_references[]` (type, masked number, issuing authority, expiry), `nationality`, as policy requires. |
| `claim_names[]` | plaintext list | Which claims exist; no values. |
| `claim_schema_version` | text | `ukyc.identity-block-claims.v1` |
| `claim_fingerprints`, `fingerprint_key_version` | institution-keyed HMAC per claim | Lets a refresh compute `changed_claim_names` and `material_change` without decrypting the previous version. Under a different key version everything counts as changed, so a rotation never under-reports. |
| `source_session_id`, `source_decision_id` | FK | The session that produced this version. |
| `ovd_record_ids[]`, `evidence_ids[]` | FK arrays | Provenance. |
| `material_change` | bool + `changed_claim_names[]` | Drives credential cascades ([§7.4](#74-lifecycle-and-cascades)). |
| `created_at` | timestamptz | — |

**Never in an Identity Block:** raw documents (C1), biometric templates (separate
[Holder Biometric Reference](10-state-machines.md#3010-holder-biometric-reference)), scores, other
institutions' identifiers, global identifiers, plaintext PII, reliance links.

**Subject reservation (Phase 1A, added 2026-09-18).** One person has one block per institution, and that
is decided when the person is first claimed, not when a block is activated.

- **Reserve at the earliest authoritative check.** A new customer's duplicate check claims the person for
  the session's provisional block by giving it the lookup index. The unique index on
  `(institution_id, lookup_index)` makes the claim atomic: of any number of sessions for one person
  checked at once, exactly one succeeds.
- **Reserve again before deciding, and before a reviewer's VERIFIED.** A policy may not run the duplicate
  check, or may accept it UNKNOWN. A VERIFIED decision is therefore recorded only while the reservation is
  held, and a conflict found at that point is decided as a duplicate. A later session never replaces a
  VERIFIED decision; historical decisions stay historical ([10 §30.19](10-state-machines.md#3019-decision)).
- **Release.** A discarded block (session rejected, cancelled or expired) gives the person back. The
  database requires it.
- **Classify the conflict.** The block that holds the person says which case it is, as a reason code on the
  duplicate finding and the decision:

| Holder | Kind (reason code) | Phase 1A route | Target route |
|---|---|---|---|
| A provisional block of another in-flight session | `DUPLICATE_CONCURRENT_ONBOARDING` | Manual review | Manual review |
| An operational block with the same claims | `DUPLICATE_EXISTING_IDENTITY` | Manual review | Reuse of the existing identity (Phase 1B) |
| An operational block whose claims differ | `DUPLICATE_KYC_CHANGE_SUSPECTED` | Manual review; the institution runs a CDD refresh of the existing block, which is Phase 1A's change flow ([§7.3](#73-versioning-and-cdd-refresh)) | The KYC change flow ([18 §C](18-kyc-change-propagation.md#c-concurrent-and-conflicting-requests)) |
| A closed, revoked or archived block (the index is kept until purge) | `DUPLICATE_PRIOR_RELATIONSHIP_ENDED` | Manual review | Manual review; a returning customer is an open decision ([16 §47](16-phase-boundaries-and-roadmap.md#47-open-decisions)) |

A reviewer can verify a held duplicate only once the holder is gone, for example a concurrent session
that was rejected. Otherwise the resolution is refused with `DUPLICATE_BLOCK_FOUND`, and the reviewer
rejects. Found by the Sprint 1.3 system run, where five simultaneous onboardings of one person all passed
a check that only looked.

### 7.3 Versioning and CDD Refresh

- Each CDD refresh is a new `ONBOARDING_FULL` Verification Session of subtype `CDD_REFRESH` against the
  existing block. On `VERIFIED`, a new immutable version is appended. The block **stays `ACTIVE`**, and
  there is no `UPDATED` state ([00 H6](00-baseline-critique.md#b-high-findings)).
- **Material change** means a change to `legal_name`, `date_of_birth`, or revocation/expiry of an OVD relied on for
  identity. Material changes revoke the institution's outstanding credentials for that block. Non-material
  changes supersede them only if the issuer re-issues ([04 §14.5](04-credential-and-presentation.md#145-immutability-and-re-issuance)).
- `cdd_due_at` is recomputed on each version. When it passes without a refresh, the block remains
  `ACTIVE`, but its credentials' `valid_until` has already been bounded by it
  ([04 §14.4](04-credential-and-presentation.md#144-validity-window)).

### 7.4 Lifecycle and Cascades

Lifecycle: `PROVISIONAL → ACTIVE ↔ SUSPENDED → CLOSED | REVOKED → ARCHIVED → PURGED`, and
`PROVISIONAL → DISCARDED`. Full table: [10 §30.9](10-state-machines.md#309-identity-block).

**Phase 1A implementation.** Cascades run through a `Dependent` interface, inside the block transition's
unit, with every dependent row locked alongside the block in the canonical order. If any dependent
fails, the block transition rolls back with it. Phase 1A's only dependent is the Holder Biometric
Reference. The credential, reliance-link and notice columns below arrive in Phase 1B as further
dependents, not as changes to the block.

| Block transition | Effect on this institution's credentials | Effect on its Holder Biometric Reference | Effect on reliance links **where this block is the relier block** | Notices to reliers of **this institution's credentials** |
|---|---|---|---|---|
| `PROVISIONAL → ACTIVE` | Issuance may be requested | Enrolled reference `ACTIVE` (if consented) | Link created if origin is reuse ([§8.5](#85-link-creation)) | — |
| `PROVISIONAL → DISCARDED` (session rejected or expired) | None exist | Reference `DESTROYED` | None exist | — |
| `ACTIVE → SUSPENDED` (investigation) | All `ACTIVE` → `SUSPENDED` | `SUSPENDED` (no holder match) | Relier's own links → `SUSPENDED` | `CREDENTIAL_SUSPENDED` notice |
| `SUSPENDED → ACTIVE` | Credentials suspended by this cascade → `ACTIVE` | `ACTIVE` | Links suspended by this cascade → `ACTIVE` | `CREDENTIAL_REINSTATED` notice |
| `ACTIVE/SUSPENDED → CLOSED` (relationship ended normally) | No new issuance; existing credentials run to `valid_until` unless issuer policy revokes (**default: run to expiry**) | `REVOKED` at `valid_until` of the last credential | Relier links → `RETENTION_ONLY` | None, unless revoked |
| `ACTIVE/SUSPENDED → REVOKED` (fraud / identity invalid) | All → `REVOKED(reason=BLOCK_REVOKED)` | `DESTROYED` | Relier links → `REVOKED` | `CREDENTIAL_REVOKED(reason_class=ISSUER_REVOKED)` |
| `CLOSED/REVOKED → ARCHIVED` | Unchanged (historical) | — | Unchanged | — |
| `ARCHIVED → PURGED` (retention ended) | Disclosure material (C5) crypto-shredded; signed bytes and receipts retained for verification history | — | — | — |

### 7.5 What Institutions Can Do With Their Blocks (API)

The owning institution only ([12 §34](12-api-contract.md#34-api-contract)):

- `GET /api/v1/identity-blocks/{block_id}`: status, current version metadata, claim names; claim values only with `purpose_of_use=CDD_REVIEW` and a reviewer role.
- Start CDD refresh: `POST /api/v1/verification-sessions` with `session_type=ONBOARDING_FULL`, `subtype=CDD_REFRESH`, `block_id`.
- `POST /api/v1/identity-blocks/{block_id}/suspend | reinstate | close | revoke` (reason required).
- **Not provided:** any endpoint that lists relationships, other institutions, or links of another institution.

## 8. Identity Block Graph

### 8.1 Model

```mermaid
flowchart LR
  subgraph BankA["Bank A (issuer) — sees only its own side"]
    IBA["Identity Block A<br/>(Bank A owns, CDD by Bank A)"]
    LIN["Credential lineage X<br/>crd_1 → crd_2 (supersedes)"]
    IBA --> LIN
  end
  subgraph Platform["Platform router (internal only)"]
    MAP["lineage_ref(X) → {reliance links}"]
  end
  subgraph BankB["Bank B (relier) — sees only its own side"]
    IBB["Identity Block B<br/>(Bank B owns, CDD by Bank B)"]
    L["Reliance Link L<br/>relier_block = B<br/>issuer_institution = A<br/>issuer_lineage_ref = opaque<br/>basis = transfer T, consent C"]
    IBB --> L
  end
  L -. "opaque ref" .-> MAP
  MAP -. "status notices only" .-> L
  LIN -. "status events" .-> MAP
```

- **Nodes** are institution-owned Identity Blocks.
- **Edges** are **Reliance Links**: directional, from a relier's block to an issuer's *credential lineage*,
  which belongs to the issuer's block. The edge connects two institution blocks of the same person, as A1 requires.
- **Asymmetric visibility.** The relier sees its link and the issuer institution id. The issuer sees
  nothing about the link. The platform router resolves `issuer_lineage_ref` internally only to route status notices.
- **No central identity network record.** There is no "person" node, global id, or cross-institution
  cluster table.

### 8.2 What the Graph Provides and Does Not

| Provides (Phase 1) | Does **not** provide |
|---|---|
| A durable, consented, holder-verified connection between one institution's block and another institution's credential lineage for the same person | A universal customer record or global identity truth |
| Routing of issuer status notices (revoked, suspended, superseded, key compromise) to reliers | Discovery of which institutions a person is associated with |
| Duplicate prevention: one link per `(relier_block, issuer_lineage)` | Any score, global or combined |
| Auditable creation, suspension, revocation, expiry and retention with full provenance | Transitive identity equivalence |
| Connection of pre-existing customers at two institutions without new KYC (`LINK_ONLY`) | Permission to bypass consent or relying-party policy |
| — | Propagation of relier-side risk signals back to the issuer (Phase 5) |
| — | Discovery of links for people who never presented (no probabilistic or biometric matching; Phase 5) |

### 8.3 Visibility Matrix

| Information | Relier (Bank B) | Issuer (Bank A) | Holder | Other institutions | Platform operations |
|---|---|---|---|---|---|
| That link L exists | Yes (own link) | **No** | Yes (holder channel lists their consents and resulting links) | **No** | Yes (audited) |
| Relier block id | Yes | **No** | No | No | Yes |
| Issuer institution id | Yes (already known from credential) | Yes (itself) | Yes | No | Yes |
| Issuer block id / subject reference | **No** | Yes | No | No | Yes |
| Credential id | In delivered envelope (signed bytes) | Yes | Yes | No | Yes |
| Other reliers of the same lineage | **No** | **No** | Yes (own consents) | **No** | Yes |
| Count of reliers | **No** | **No** | Yes | No | Yes (aggregate metrics only, no per-issuer breakdown exported) |
| Notices routed | Receives own notices | **No** delivery receipt | Summary | No | Yes |

### 8.4 Status-Notice Routing

| Upstream event (issuer side) | Notice to reliers (coarse) | Relier default policy action |
|---|---|---|
| `CredentialRevoked` (any reason) | `UPSTREAM_CREDENTIAL_REVOKED` + `reason_class ∈ {ISSUER_REVOKED, MATERIAL_CHANGE, KEY_COMPROMISE}` | Link → `SUSPENDED`; relier review; `REVOKED` if `ISSUER_REVOKED` and review confirms |
| `CredentialSuspended` / `CredentialReinstated` | `UPSTREAM_CREDENTIAL_SUSPENDED` / `_REINSTATED` | Link → `SUSPENDED` / back to `ACTIVE` if suspended by notice |
| `CredentialSuperseded` | `UPSTREAM_CREDENTIAL_SUPERSEDED` | None; relier may request re-presentation |
| `KeyRevoked(COMPROMISED)` affecting the lineage's receipts | `ISSUER_KEY_COMPROMISE_NOTICE` (+ whether in SUSPECT window) | Link → `SUSPENDED` if in window |
| Credential reaches `valid_until` | none (the relier knows `reliance_valid_until`) | Link → `EXPIRED` by sweeper |

One notice does **not** come from an upstream event, and so does not belong in the table above:

| Event | Notice to the relier | Action |
|---|---|---|
| The holder challenges a reliance on the credential they hold (Flow F, trigger 1) | `RELIANCE_CHALLENGED_BY_HOLDER`, `reason_class = HOLDER_CHALLENGE` | Link → `SUSPENDED(CHALLENGED)` in the same unit as the notice. Only the relier is told; the issuer learns nothing, because who relied on its credential is still none of its business. Added in Sprint 1.9 — the suspension existed and the notice did not, so a relier could stop being able to rely on a link without being told |

- **Mechanism.** The router writes `reliance_notices` rows in the relier's tenant within the same transaction
  as consuming the issuer's outbox event. Reliers pull notices via API (webhooks are Phase 2).
- **Blindness.** The issuer's transaction never reads link rows or receives counts. Routing runs as a
  separate platform consumer of the outbox ([11 §31](11-events-audit-data-model-cache.md#31-event-model)).

### 8.5 Link Creation

The only creation path is Bank B's `ONBOARDING_REUSE` Verification Session transitioning to `VERIFIED`
([10 §30.4](10-state-machines.md#304-verification-session)). In that single transaction:

1. The session's `CREDENTIAL_REUSE` evidence references a transfer session in `DELIVERED` whose `relying_institution_id` equals the session's institution.
2. The relier block is activated (new block `PROVISIONAL → ACTIVE`, or an existing block referenced for `LINK_ONLY`).
3. A `reliance_links` row is inserted as `ACTIVE`, with an immutable `reliance_link_basis` row. A unique constraint on `(relier_block_id, issuer_lineage_ref)` holds; if a link already exists, a new basis row is appended and `reliance_valid_until` extended instead ([§9.4 Q13](#94-answers-to-the-sixteen-hard-questions)).
4. The router mapping `issuer_lineage_ref → link_id` is written in the platform tenant.
5. Domain events `IdentityBlockActivated` and `RelianceLinkCreated`, with audit records in the relier and platform chains.

There is **no API to create a link** directly. A DB trigger rejects inserts whose basis does not reference
a `DELIVERED` transfer and a `VERIFIED` reuse session of the same relying institution (invariant I11).

**As built (Sprint 1.7).** The block is activated first, on its own, as an initial onboarding's is; the
link, its basis and the router mapping are written **in the same unit as the session's move to
`VERIFIED`, after that move**, because the I11 trigger refuses a basis whose reuse session has not
verified. So a link cannot exist without the decision behind it, and a session cannot reach `VERIFIED`
while the graph refuses its link — the unit rolls back, the session stays `DECISION_MADE`, and the error
says why. The link's terms (upstream assurance, reliance validity, the holder check's method and class)
are taken from the intake's own evidence rather than from the issuer's rows, so each traces to the record
that justified it.

**Open question, raised by the same batch.** A block onboarded by reuse has no document of its own, so its
`lookup_index` is computed over the identifying claims it does have. It is therefore **not comparable**
with a directly-onboarded block's index for the same person, and the unique constraint will not catch a
duplicate across the two origins. `LINK_ONLY` is the path that avoids it. Whether the index's definition
should change, or a claim-fingerprint duplicate check should run for reuse, needs a decision before
Phase 5's matching work.

### 8.6 Traversal

**Phase 1 has no graph traversal.** The complete set of graph queries is:

| Query | Who | Returns | Scope |
|---|---|---|---|
| G1: links of my block | Relier | Own links for own block | Single tenant |
| G2: my link by id | Relier | One link + basis | Single tenant |
| G3: existing link for `(my block, lineage in delivered credential)` | Reuse onboarding service on behalf of the relier | Boolean + link id | Single tenant; used for dedupe |
| G4: links for lineage ref X (router) | Platform router (internal service identity, no API) | Link ids → relier tenants, for notice routing only | Platform internal; audited; never exposed |
| G5: holder's consents and resulting links | Holder (holder channel, after holder verification) | The holder's own consent history | Holder session |

No query returns another institution's blocks, links or relationship counts. Composing paths across
edges is impossible because edges point to issuer lineages, not to other reliers. Sequence:
[13 §38](13-end-to-end-flows.md#38-graph-traversal-sequence).

## 9. Link Semantics

### 9.1 Definition

> A **Reliance Link** `L = (relier_institution R, relier_block B, issuer_institution I, issuer_lineage_ref X, basis)`
> asserts that, in transfer `T` under consent `C`, a live holder verified 1:1 against issuer `I`'s
> reference presented credential lineage `X`, validly signed and receipted by `I` and ACTIVE at the time.
> `R` accepted it under policy version `P`, and `R`'s own onboarding decision `D = VERIFIED` associated that
> holder with `R`'s block `B`.
>
> **It permits** `R` to treat `B` as held by the same natural person as the subject of `X`, for `R`'s own
> CDD records and for receiving `I`'s status notices about `X`, until `reliance_valid_until`.
>
> **It does not** make `I`'s block and `B` the same record. It does not let `R` or `I` discover other
> institutions. It carries no score, no transitive equivalence, and no consent for any future transfer.

### 9.2 Link Record

Mapped to the Master Prompt's recommended edge fields:

| Recommended field | Phase 1 field | Visibility | Notes |
|---|---|---|---|
| `relationship_id` | `link_id` (`lnk_`) | Relier | — |
| `source_block_id` | `relier_block_id` | Relier | — |
| `target_block_id` | *not stored in relier row*; resolvable by the platform router via `issuer_lineage_ref` | Platform internal | Prevents the issuer block id becoming a correlator. |
| `source_institution_id` | `relier_institution_id` | Relier | — |
| `target_institution_id` | `issuer_institution_id` | Relier | Already known from the credential. |
| `link_type` | `CREDENTIAL_RELIANCE` \| `EXISTING_CUSTOMER_LINK` | Relier | [§9.3](#93-link-types). |
| `status` | FSM [30.11](10-state-machines.md#3011-reliance-link) | Relier | — |
| `created_at`, `created_by` | timestamp, relier principal of the reuse decision | Relier | — |
| `purpose` | `purpose_code` of originating transfer | Relier | — |
| `authorization_reference` | `authorization_id` | Relier | — |
| `consent_reference` | `consent_id` | Relier, holder | — |
| `evidence_reference(s)` | `authenticity_evidence_id`, `validity_evidence_id`, `liveness_evidence_id`, `holder_match_evidence_id`, `reuse_decision_id` (in basis row) | Relier | — |
| `commitment_reference(s)` | `credential_digest`, disclosed claim commitments (in basis row) | Relier | — |
| `match_method` | `ISSUER_ENROLLED_FACE_1TO1` | Relier | — |
| `match_assurance / confidence` | `holder_verification_assurance` (method + provider class + level); **no numeric confidence** | Relier | Phase 1 links are not probabilistic. |
| `model_id / model_version` | From holder verification evidence | Relier | — |
| `policy_version` | Relier pre-disclosure and onboarding policy versions | Relier | — |
| `valid_from / valid_until` | `valid_from`, `reliance_valid_until` (= upstream `valid_until`, extended by later presentations) | Relier | — |
| `suspension_metadata` | Latest `reliance_link_events` of type suspend (reason, actor, at) | Relier | — |
| `revocation_metadata` | Revocation event | Relier | — |
| `provenance` | `reliance_link_basis` rows (append-only) + presentation receipts | Relier | — |
| *(added)* `issuer_lineage_ref` | `HMAC(platform_routing_key, issuer_institution_id ‖ credential_lineage_id)` | Relier (opaque) | Resolvable only by the router. |
| *(added)* `upstream_overall_assurance` | From the credential | Relier | — |

### 9.3 Link Types

| Type | Status | Created by | Meaning |
|---|---|---|---|
| `CREDENTIAL_RELIANCE` | **Implemented (1B)** | `ONBOARDING_REUSE` session with claims delivered | New relier block onboarded by reuse of the issuer credential. |
| `EXISTING_CUSTOMER_LINK` | **Implemented (1B)** | `ONBOARDING_REUSE` session in `LINK_ONLY` mode | Existing relier block connected to the issuer credential lineage; no claims delivered. |
| `MATCH_DERIVED` | **Reserved (Phase 5)** | Privacy-preserving matching (pairwise identifiers / blind index) + holder consent + bilateral confirmation | Uses reserved states `PROPOSED`, `MATCH_EVIDENCE_PENDING`, `REJECTED`. Not implemented; no schema columns depend on it. |
| Any transitive type | **Not defined** | — | Would require its own ADR with justification ([ADR-005](adr/ADR-005-non-transitive-relationships.md)). |

### 9.4 Answers to the Sixteen Hard Questions

| # | Question | Phase 1 answer |
|---|---|---|
| 1 | What exactly does an Identity Block Link mean? | [§9.1](#91-definition): a directional, consented, holder-verified reliance of one institution's block on another institution's credential lineage, for CDD records and status notices only. |
| 2 | What evidence is required to create one? | All of: (A) credential authenticity VALID with receipt; (B) validity ACTIVE per fresh status list; (C1) fresh liveness PASS and (C2) 1:1 holder match PASS from the same capture; (D) consent CONSUMED for this transfer; (E) relier pre-disclosure acceptance; (F) presentation receipt; (G) relier `ONBOARDING_REUSE` decision `VERIFIED`. `LINK_ONLY` also requires the relier's attribute confirmation against its existing block, per policy. |
| 3 | Who can propose it? | Nobody "proposes" a link. The **holder** initiates by engaging a relying party's request and presenting. A relying party can request claims, but cannot name a person or an issuer block. |
| 4 | Who approves it? | The **holder** (consent + live verification) and the **relier** (its own onboarding decision). The **issuer does not approve**: requiring issuer approval would reveal the relier to the issuer and let the issuer block portability. The issuer's authority is expressed through its signature and status list. |
| 5 | Can a bank create a link unilaterally? | **No.** No link-creation API exists; a DB trigger enforces that links derive from a `DELIVERED` transfer and a `VERIFIED` reuse session of the same institution. |
| 6 | What relationship types exist? | [§9.3](#93-link-types): `CREDENTIAL_RELIANCE` and `EXISTING_CUSTOMER_LINK` implemented; `MATCH_DERIVED` reserved for Phase 5; no transitive types. |
| 7 | Does each edge have an assurance/confidence level? | Yes, as **classes**, not probabilities: `holder_verification_assurance` (method, provider class, level) and `upstream_overall_assurance`. No numeric confidence because Phase 1 links are not match-derived. |
| 8 | Can a relationship expire? | **Yes.** `ACTIVE → EXPIRED` at `reliance_valid_until` (upstream credential validity). A later presentation in the same lineage extends it. After expiry the relier keeps the record for retention but receives no notices. |
| 9 | Can it be challenged? | **Yes.** The holder can challenge via the holder channel ("I did not do this"). The relier can open its own investigation. Platform trust operations can act on an incident. Challenge → `SUSPENDED(reason=CHALLENGED)`. The issuer cannot see the link; it challenges by acting on its own credential or block (which routes a notice). |
| 10 | Can it be suspended? | **Yes.** `ACTIVE → SUSPENDED` by the relier, platform trust operations, or automatically per relier policy on an upstream notice. `SUSPENDED → ACTIVE` on clearance. |
| 11 | Can it be revoked? | **Yes.** `ACTIVE/SUSPENDED → REVOKED` by the relier (confirmed false or unwanted), platform trust operations (confirmed fraud), or per relier policy on `UPSTREAM_CREDENTIAL_REVOKED(ISSUER_REVOKED)` after review. Revoked is terminal. |
| 12 | How is provenance stored? | Immutable `reliance_link_basis` rows (transfer, receipts' digests, evidence ids, consent, authorization, reuse session, decision, policy versions), append-only `reliance_link_events`, and the relier's and platform's hash-chained audit records. |
| 13 | Can evidence strengthen a relationship? | Not numerically. A later successful presentation of the same lineage (or its superseding credential) appends a new basis row and extends `reliance_valid_until`. It does not create a second link (unique constraint). Relier CDD refreshes update the relier block version, not the link. |
| 14 | How are conflicting signals handled? | Never by majority vote or merging. (a) Delivered claims conflict with the relier's own records → reuse session `MANUAL_REVIEW`, no link until resolved. (b) Upstream revocation after link creation → notice → relier policy suspends and reviews. (c) Holder challenge contradicts successful verification → `SUSPENDED` pending investigation. (d) Two issuers' lineages linked to one relier block disagree → relier review; each link is judged separately; each issuer stays authoritative for its own block. |
| 15 | Are links transitive? | **No.** |
| 16 | If A→B and B→C, can A→C be inferred? | **No**, and it is structurally prevented. Links point from a relier block to an issuer **credential lineage**, not to blocks. The router routes notices only along direct links. A credential Bank B issues on reliance alone carries `evidence_basis=RELIANCE` with capped assurance, and default relier policy rejects such credentials ([04 §14.6](04-credential-and-presentation.md#146-reliance-based-issuance-cap-non-transitivity)). No API composes paths. |

## 10. Link State Machine

Full transition table with triggers, actors, guards, DB effects, events, audit, retry, idempotency and
failure handling: [10 §30.11](10-state-machines.md#3011-reliance-link).

```mermaid
stateDiagram-v2
  [*] --> ACTIVE: reuse session VERIFIED (only creation path)
  ACTIVE --> SUSPENDED: relier / trust ops / upstream notice / holder challenge
  SUSPENDED --> ACTIVE: cleared
  ACTIVE --> REVOKED: confirmed false, fraud, or relier decision
  SUSPENDED --> REVOKED: investigation confirms
  ACTIVE --> EXPIRED: reliance_valid_until passed
  EXPIRED --> ACTIVE: new presentation of same lineage (basis appended)
  ACTIVE --> RETENTION_ONLY: consent withdrawn or relier block CLOSED
  SUSPENDED --> RETENTION_ONLY: consent withdrawn or relier block CLOSED
  EXPIRED --> RETENTION_ONLY: relier block CLOSED
  RETENTION_ONLY --> CLOSED: retention period ended
  REVOKED --> CLOSED: retention period ended
  CLOSED --> [*]

  note right of ACTIVE
    Reserved Phase 5 (MATCH_DERIVED only):
    PROPOSED → MATCH_EVIDENCE_PENDING → ACTIVE | REJECTED
  end note
```

**Baseline corrections.**

- There is no `PROPOSED` or `MATCH_EVIDENCE_PENDING` in Phase 1: presentation-derived links are born `ACTIVE` in the creating transaction.
- `SUSPENDED → REVOKED` added (the baseline could not revoke a suspended link).
- `ACTIVE → EXPIRED` added (the baseline expired only pending links).
- `RETENTION_ONLY` added so that consent withdrawal stops use without destroying the relier's record-keeping.

## Graph Privacy Controls

| Threat | Phase 1 control | Residual risk |
|---|---|---|
| **Global enumeration** ("list all institutions of person P") | No person node, no global id, no relationship-listing endpoint; G1–G5 are single-tenant or holder-scoped | Platform operator can query DB (trust statement) |
| **Institution discovery** (issuer learns reliers) | Relier-owned links; router never returns counts or ids to issuers; issuer audit chain records no relier identity | Timing correlation of share-code issuance and later notices (low; notices flow issuer → relier only) |
| **Relationship inference** from API errors or timing | Coarse RP projection before holder verification; uniform error codes for unknown or unauthorised ids (`404 NOT_FOUND` for both) | Response-time side channels; mitigated by constant-shape responses (performance tests) |
| **Graph-neighbourhood leakage** | Edges point to lineages, not blocks; no multi-hop queries | — |
| **Identity correlation** across institutions | Institution-scoped `subject_reference`, institution-keyed `lookup_index`, opaque `issuer_lineage_ref`; no block ids in credentials | Credential linkability across colluding reliers ([04 §14.8](04-credential-and-presentation.md#148-linkability-accepted-phase-1-risk)) |
| **Unauthorised traversal** | No traversal capability exists; authorization matrix ([08 §24](08-consent-authorization-revocation.md#24-authorization)) | — |
| **Link poisoning / false link creation** | Creation only from full evidence chain A–G; a DB trigger enforces basis; holder verification is single-capture 1:1 | Stand-in/unvalidated liveness in Phase 1 (hard gate blocks outside dev) |
| **Stale link usage** | `reliance_valid_until`; sweeper `EXPIRED`; notices on upstream change | Up to sweeper interval (default 5 min) |
| **Revoked link use** | Links grant no data access. Any new data requires a new consented transfer, which does not consult links. | — |
| **Metadata leakage** (counts, timestamps in audit or exports) | Audit exports per tenant contain only that tenant's events; platform metrics aggregate without issuer breakdown | Operator access |
| **Malicious institution** (relier creates fake reliance, or issuer mass-revokes to learn reliers) | Relier cannot create links without holder verification; issuer revocation produces no feedback about reliers | Malicious relier with a colluding presenter still needs a live 1:1 match against the issuer reference |
