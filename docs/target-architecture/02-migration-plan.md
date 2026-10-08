# Migration Plan — Platform Custody to Institution-Held Data

> **Status: PROPOSED.** 2026-10-08, against `feature/phase-2-sprint-2.1-hardening` at `9f1a828`.
> Planning only; nothing has been implemented. Baseline: [01-audit.md](01-audit.md).
> Before any step is built: Gate 2 accepted, roadmap amended and ADRs written (OD-1, §25).

Four facts from the code that shape this plan:

- **The government signature can be re-verified.** A source document is canonical JSON
  (`signed_bytes`) with an Ed25519 signature and a `key_id` (`ovd/verifier.go:20`, verified at `:184`
  under `CtxSourceDocument`). Anyone holding the bytes and the issuer's public key can check it.
- **But the credential doesn't let anyone re-check it.** The document commitment covers
  `material_digest_hmac` (`credential/assemble.go:327`), an HMAC under the platform's key, and reliers
  never receive the government-signed document.
- **Government issuer keys never reach the registry.** They are rows in `document_issuer_keys`
  inserted directly (`devwiring/devwiring.go:67`). `DOCUMENT_ISSUER_KEY_CHANGED` exists in
  `trust/entries.go:40` but only tests write it, and `snapshot.Snapshot` carries no government keys.
- **Block versions can work without stored values.** Material change between versions is a diff of
  HMAC fingerprints (`identityblock/claims.go:205 Fingerprint`, `:257 Diff`).

---

## 1. Executive summary

1. **Make the government signature verifiable first.** Commit to a plain SHA-256 of the government-signed
   bytes; register government keys through the registry's existing, unused entry type. Small, additive,
   worth doing whatever else is decided.
2. **Add a custody seam.** `custody_mode` (`PLATFORM_LEGACY` | `INSTITUTION`) on every custody-bearing
   row, and store interfaces (`InstitutionDocumentStore`, `InstitutionCredentialStore`,
   `InstitutionCaptureStore`) with mock and real adapters. New records go to institutions; old records
   stay readable.
3. **The identity block becomes an anchor** — fingerprints, commitments, digests, references, no claim
   values — under a **new uKYC-internal `identity_anchors` table** never shown to institutions.
   Institutions keep their own pairwise relationship (the block).
4. **Credentials become institution-held.** uKYC keeps digest, receipt, status, lineage and metadata.
   Agent signing, registry receipt and status lists are unchanged.
5. **Reuse becomes institution-driven.** The relier obtains the government-signed document with the
   person's consent at the source; runs its own short-video liveness and face match against the document
   photo; uKYC resolves the identity from the government identifier; the original issuer's store releases
   the signed credential and only the authorized openings, sealed with HPKE (built in P2.2) to a one-time
   key of the relier's, relayed unread by uKYC. The relier verifies the government signature, the
   issuer's signature, the uKYC anchor and the status itself with the existing independent verifier.
6. **The holder channel is frozen, not deleted.**
7. **The trust registry is unchanged.** Only additions: write the existing `DOCUMENT_ISSUER_KEY_CHANGED`
   entry type, and a read-side snapshot projection. Anchor commitments travel inside credentials, whose
   digests the registry already logs.

## 2. Current architecture

See [01-audit.md §2](01-audit.md#2-current-architecture).

```
A. CURRENT
Institution ──API key──► uKYC api-gateway (one service, one DB role)
     ┌────────────────────────┼─────────────────────────────┬──────────────────────┐
     ▼                        ▼                             ▼                      ▼
 PostgreSQL (all tenants)  Blob FS (all tenants)     Key custody (platform)  Signing agents
 identity_block_versions   raw documents, encrypted  keyring / OpenBao       institution keys
   .claims_ct                                        KEK per institution
 ovd_records.claims_ct                               + purpose
 credentials.signed_bytes, credential_disclosures
 holder_biometric_references.template_ct
 delivered_claims / change_deliveries
 registry_entries / receipts / checkpoints  ← platform-run signed hash chain
Holder channel (platform web page) ── required for reuse
```

## 3. Target architecture

```
B. TARGET
 INSTITUTION NODE (Apex Bank)            uKYC NETWORK LAYER                   INSTITUTION NODE (Nova Finance)
 customers / accounts / KYC apps         identity_anchors (internal only)     same shape, separate data,
 government-signed documents             identity_blocks = per-institution    separate keys
 short-video captures                      relationship (pairwise subj ref)
 claim values + salts (openings)         block versions: fingerprints,
 signed credentials                        commitments, digests, refs
 evidence detail                         evidence metadata + digests
 own KMS / keys                          credential digest / status / receipt
        ▲   │ mTLS, signed requests      consent metadata, reuse requests
        │   └──────────────────────────► reliance graph, audit, notices, webhooks
        └── HPKE-sealed packages ◄────── broker (cannot open them)
                                                │
                                         trust registry (UNCHANGED)
                                                │  seam: AnchorPublisher
                                         future consortium layer (Phase 5)
```

uKYC may still *process* personal data briefly (intake verification, issuance) but *stores* none of it in
the new modes. Fully institution-side verification is a later option (OD-14).

## 4. Gap analysis

| Area | Current | Target | Change |
|---|---|---|---|
| Raw document | `raw_document_materials` + blob FS | Institution store | New intake path, custody seam |
| Claim values | block versions, OVD records, disclosures, delivered claims, change deliveries | Institution store | Five writers stop in institution mode |
| Government verifiability | HMAC commitment; government keys not in the registry | Plain digest; keys in the registry | Credential v2, registry entries |
| Credential bytes | `credentials.signed_bytes` | Institution store | Nullable; pushed to the institution |
| Openings | `credential_disclosures` | Institution store | Stop writing |
| Biometric template | `holder_biometric_references` | None | Stop enrolling |
| Video | Reference only | Institution capture store | Store adapter; processing in memory only |
| Identity block | Container of encrypted claims | Anchor | Columns change |
| Global identity | None | Internal anchor + pairwise relationships | New tables |
| Reuse | Holder-mediated transfer | Institution-driven, brokered | New flow |
| Holder | Required | Removed from new flows | Freeze |
| Registry | Platform hash chain | Unchanged; seam defined | Write government key entries |

## 5. Data ownership model

```
E. INSTITUTION STORAGE BOUNDARY
┌─────────────── Institution (owns, stores, holds keys) ─────────────────┐
│ customer, account, KYC application                                      │
│ government-signed document (signed_bytes, signature, key_id, photo)     │
│ short video                                                             │
│ normalised claim values; salts/openings                                 │
│ signed credential (bytes + signature + receipt copy)                    │
│ evidence detail it wants, its own audit                                 │
└────────────────────────────────────────────────────────────────────────┘
                 │  refs + digests + commitments only
┌──────────────── uKYC (stores, operates) ────────────────────────────────┐
│ identity_anchors (internal), identity_blocks (pairwise relationship)    │
│ block versions: fingerprints (HMAC), version digest, document digests,  │
│   evidence digests, refs                                                │
│ ovd metadata: type, issuer, key_id, source_document_digest, expiry       │
│ evidence: result, reason codes, provenance, keyed input digest          │
│ credentials: digest, key_id, receipt, status ref, lineage, validity      │
│ consents, reuse requests, reliance links, notices, audit                │
└────────────────────────────────────────────────────────────────────────┘
```

| Object | Creates | Stores | Controls | Registry now / later |
|---|---|---|---|---|
| Customer | Institution | Institution | Institution | — |
| Identity anchor | uKYC | uKYC | uKYC | — / anchor commitment |
| Identity block (relationship) | uKYC on a decision | uKYC, no values | Institution via API | via credential digest / direct anchor |
| Claims | Source; normalised by uKYC in memory | Institution | Institution | — |
| Video | Institution app | Institution | Institution | — |
| Biometric evidence | Provider, in memory | Result only in uKYC | — | — |
| Verification result | uKYC | uKYC metadata | Shared | inside credential commitments |
| Credential | uKYC assembles; issuer's agent signs | Institution | Issuer | digest (`CREDENTIAL_LOGGED`) |
| Document / evidence commitment | uKYC | credential + block version | — | covered by credential digest |
| Consent | Institution captures; uKYC records | uKYC metadata + artefact digest; institution keeps text | Both | — |
| Audit | uKYC | uKYC | Tenant acknowledges | checkpoints (later anchored) |

## 6. Initial KYC flow

```
B. TARGET INITIAL KYC (institution custody)
Person ─► Apex app (+ capture SDK*)
  1 consent captured in Apex app ──► POST /verification-sessions/{id}/consents
  2 OTP at the government source → consent code
  3 short video → Apex capture store → capture_ref + SHA-256 digest + duration
      └─► POST /verification-sessions/{id}/captures (unchanged contract)
  4 document intake, either:
      a) POST /ovd-sources {consent_code}        uKYC pulls, verifies in memory, pushes to Apex store
      b) POST /ovd-submissions {signed document} Apex pulled it; uKYC verifies in memory, keeps no copy
     in memory: signature vs government key (registry snapshot), integrity, expiry, claims parsed →
               fingerprints (HMAC), source_document_digest = SHA-256(signed_bytes)
     persisted in uKYC: OVD metadata + digest + institution_object_ref; NOTHING in blob FS
  5 liveness + identity match: short-lived read grant for the capture, processed in memory;
    uKYC keeps evidence only; no frames, no template
  6 decision (policy engine, unchanged) → VERIFIED
  7 identity block activated: version = fingerprints + document digests + evidence digests + refs;
    version_digest computed; anchor resolved or created (§11)
  8 Apex creates the customer in its own DB, keyed by its own id ↔ uKYC block_id / subject_reference
  9 issuance: Apex POST /issuance-jobs with claim values → uKYC checks them against the fingerprints →
    payload v2 (commitments + anchor_commitment) → Apex's agent signs (unchanged) → registry logs the
    digest (unchanged) → signed credential + openings pushed to Apex's credential store
```

\* There is no SDK in the repo; only the `capture_ref` contract exists.

## 7. Document storage migration

| Option | Fit with the code | Verdict |
|---|---|---|
| **C: pluggable store alone** | `blob.Store` is already an interface, but bytes are encrypted under **platform** keys (`Materials.Stage` → `keys.WrapDEK`) and read back by the platform (`ovd/providers.go:142 ReadAll`) — bytes move, control doesn't | Insufficient alone |
| **B: uKYC fetches, pushes to the institution, keeps references** | Keeps the `/ovd-sources` contract and `DocumentSource.Fetch`; needs document checks to run on the in-memory bytes | Transitional default |
| **A: institution fetches and submits** | Natural: the government signature makes the fetcher irrelevant. Needs a new endpoint | Target mode |

**Recommendation: C as the mechanism, B for the existing route, A alongside**, through one intake core:

```
ovd.Intake.Accept(ctx, SignedDocument, custodyMode)
   verify signature (SourceDocumentVerifier, unchanged)
   parse claims (ParseClaims, unchanged), fingerprints, SHA-256(signed_bytes)
   run DOCUMENT_SOURCE_SIGNATURE / INTEGRITY / EXPIRY checks synchronously
     (today they run later through the worker reading ReadAll)
   custody: PLATFORM_LEGACY → Materials.Stage (today's path)
            INSTITUTION     → InstitutionDocumentStore.Put → ref, check the returned digest
   persist OVD metadata only
```

- **Out of PostgreSQL (new records):** `ovd_records.normalised_claims_ct`, `claims_dek_id`, `material_id`.
- **Out of the blob store:** every new raw document.
- **Stays:** `document_type`, `document_issuer_id`, new `document_issuer_key_id`, `source_ref`, new
  `source_document_digest`, `document_expiry`, `document_number_masked`, `document_number_index`,
  state, `verified_at`, new `institution_object_ref`.
- **Reference only:** the institution's document locator.
- **Hash / commitment:** `source_document_digest` (plain), claim fingerprints (HMAC), the credential's
  document commitment.
- **Encrypted by uKYC:** only legacy rows until migrated.
- **Key control:** the institution, in its own store and KMS; uKYC never sees that key.

## 8. Video / biometric storage migration

| Question | Answer |
|---|---|
| Raw video stored | Institution `InstitutionCaptureStore`; the app uploads directly |
| Controlled by | The institution |
| uKYC processing | In memory only: the provider gets a short-lived, single-use read grant (`capture_ref`, digest, expiry), fetches, processes, drops; `capture_digest` re-checked against the bytes |
| Deleted after processing | Everything the provider fetched; uKYC never wrote it |
| Frames persisted | No — only provider-asserted facts that already exist |
| Templates | None for new flows. Today's template exists only for the holder match at reuse (`biometricref/match.go`); in the target the relier matches live video to the **government document photo** |
| Device-side templates | Not needed; possible later |
| Biometric info entering uKYC | Evidence results, provider class, model versions, keyed `input_digest`, `capture_digest` — no media, embeddings or templates |
| Cryptographic representation | `capture_digest` + the evidence commitment in the credential |

Real video liveness is P1.12, deferred until after Phase 6; the storage path and contracts can be built
now, with the stand-in still evaluating.

## 9. Credential storage migration

| Question | Answer |
|---|---|
| Move `credentials.signed_bytes`? | Yes in institution mode (nullable, CHECK tied to `custody_mode`) |
| Move `credential_disclosures`? | Yes — no new writes; openings go to the issuer's store |
| uKYC keeps | `credential_id`, `credential_digest`, `key_id`, `receipt`, `receipt_log_seq`, status list ref, lineage, `supersedes`, block reference, `valid_until`, state, `policy_version`, new `credential_schema_version` |
| Verification | Unchanged maths: `verifier.Verify` checks the issuer's signature under the key from the registry snapshot at `receipt_log_seq`, the receipt, and the digest against `CREDENTIAL_LOGGED` |
| Revocation / status | Unchanged (`credential_status_events`, status lists, `STATUS_LIST_PUBLISHED`) |
| Verifier independence | `internal/verifier` already has no domain or database dependency |
| Retrieval | `InstitutionCredentialStore.Release(authorization)`: the issuer's store checks a uKYC-signed authorization (audience = relier's one-time HPKE key, credential digest, claim scope, nonce, expiry) and returns an HPKE-sealed package; uKYC relays it unread |
| Issuance | `assemble.go` stays; claim values come from the institution, checked against fingerprints; output pushed to the store instead of `INSERT credential_disclosures` |

**Credential payload v2** (`portable.Payload`, new `credential_schema_version`; verifier accepts v1 and v2):

- `document_commitments[i] = Commit(salt, SHA-256(gov signed_bytes) ‖ document_issuer_key_id)`
- new `anchor_commitment` = the block version's `version_digest`
- `holder_binding` replaced by an `identity_binding` statement (relier performs a live match to the
  source photo)

## 10. Identity block redesign

`identity_blocks` (the relationship) keeps `block_id`, `tenant_id`, `institution_id`,
`subject_reference` (random, pairwise), lifecycle, CDD and retention fields, and gains `anchor_id`
(nullable for legacy) and `custody_mode`.

`identity_block_versions`:

| Column | Action |
|---|---|
| `claims_ct`, `claims_dek_id` | NULL when custody is INSTITUTION (CHECK); kept for legacy |
| `claim_names`, `claim_fingerprints`, `fingerprint_key_version`, `claim_schema_version` | Keep |
| `ovd_record_ids`, `evidence_ids`, `source_session_id`, `source_decision_id` | Keep (references) |
| new `source_document_digests` bytea[], `document_issuer_key_ids` text[] | Provenance |
| new `evidence_digests` bytea[] | Hashes of `commit.EvidenceCore` |
| new `version_digest` | SHA-256 of the canonical version body — **the anchor commitment** |
| new `anchor_publication_id` | Future seam |

`version_digest` covers block id, version number, claim names, fingerprints, document digests and issuer
keys, evidence digests, source decision id and `created_at`, canonicalised with `canonjson`.

```
F. IDENTITY BLOCK → TRUST REGISTRY
identity_block_versions.version_digest ──► credential payload v2 .anchor_commitment
                                                  │ (signed by the issuer's agent)
                                                  ▼
                                    credential_digest ──► registry CREDENTIAL_LOGGED (UNCHANGED)
           seam: AnchorPublisher { CredentialEmbed (now) | RegistryEntry (later) | Ledger (Phase 5) }
                                                  ▼
                                    anchor_publications records how each digest was anchored
```

## 11. Global identity / identity resolution

Making `subject_reference` global is unsafe: it is returned to institutions and would become a
cross-institution linker.

```
identity_anchors           (uKYC-internal; never in any API response, notice, webhook, credential)
  anchor_id, state ACTIVE|MERGED|CLOSED, merged_into, created_at
anchor_resolution_keys
  anchor_id, index_type ('SOURCE_SUBJECT', 'DOCUMENT_NUMBER:<type>'),
  resolution_index = HMAC(resolution key, normalised government-verified identifier),
  key_version, created_from_ovd_id
identity_blocks            (relationship, pairwise, one per institution and person; gains anchor_id)
```

- The index is built only from identifiers inside a government-signed document that passed signature
  verification. No fuzzy or demographic matching.
- The resolution key is a new `digest` purpose: platform-wide, separate from the per-institution index
  key, in OpenBao, every use logged.
- Institutions see only their own `subject_reference` and `block_id`; reliance links already use an
  HMAC `issuer_lineage_ref`; reuse responses carry no anchor id and no other institution's block or
  customer id.
- Enumeration resistance: resolution happens only inside a reuse request carrying a freshly pulled
  government-signed document, which needs the person's OTP at the source.
- uKYC itself can link one person across institutions — inherent in resolution and documented, as the
  roadmap's Phase 5 already says of blind indexing ("not zero-knowledge").
- Anchors merge only when one verified document carries identifiers resolving to both; merges recorded,
  never automatic on weak signals.

## 12. Reuse flow

```
C. TARGET REUSE
Person ─► Nova app
 1 Nova checks its own customer DB → not found (institution-local)
 2 Nova captures consent in its app (purpose, recipient Nova, claim scope, text version)
 3 OTP at the government source → Nova pulls the government-signed document and keeps it
 4 Nova records a short video in its capture store
 5 POST /reuse-requests {purpose, requested_claims, consent artefact, signed government document,
   capture_ref+digest, nonce digest, Nova one-time HPKE public key}
 6 uKYC: verify government signature; liveness + 1:1 match of video vs document photo (in memory);
   resolve anchor; choose eligible credential(s) (ACTIVE, status fresh, issuer accepted by Nova's
   `relying` policy, assurance ≥ minimum)
 7 uKYC sends a signed release authorization {audience = Nova one-time key, credential_digest, claims,
   nonce, expiry} to Apex's credential store (Apex is not told it is Nova)
 8 Apex store checks it → returns an HPKE package: signed credential + receipt + only the authorized
   claim openings + document opening
 9 uKYC relays it unopened and signs a reuse receipt {request, Nova, credential_digest,
   anchor_commitment, consent artefact digest, evidence results}
10 Nova verifies offline (verifier + registry snapshot):
     government signature ✔  Apex's credential signature + registry receipt ✔
     document commitment opens to SHA-256(the government document Nova holds) ✔
     claim openings match commitments ✔  anchor_commitment = value uKYC signed ✔  status ✔
11 Nova POST /reuse-requests/{id}/acceptance → uKYC creates Nova's own relationship block
   (INSTITUTION custody, fingerprints only), the reliance link (unchanged) and its basis
12 Nova stores the document, video, claims and package; creates its own customer
```

No access to Apex's database; Apex's store sees a signed authorization and a one-time key, never Nova's
identity; uKYC sees ciphertext only. Nova relies on Apex's completed CDD (evidence, assurance, policy)
instead of redoing it, while checking the government root and the person's presence itself.

## 13. Government + institution signature model

```
G. CHAIN
Government key (Ed25519; DOCUMENT_ISSUER_KEY_CHANGED — existing type, now written)
   signs  signed_bytes (canonical JSON incl. photo_digest)                 [CtxSourceDocument]
        │  SHA-256 → source_document_digest
Issuer credential_signing key (issuer's agent / OpenBao; KEY_REGISTERED/ACTIVATED, unchanged)
   signs  payload v2: claim commitments, document commitments over (source_document_digest ‖ gov key id),
          evidence commitments, anchor_commitment, status ref
        │  SHA-256 → credential_digest
Platform trust_log key (root-certified, unchanged)
   signs  receipt {registry_id, log_seq, credential_digest} + CREDENTIAL_LOGGED
Platform presentation_binding key (root-certified, unchanged)
   signs  reuse receipt {request, audience, credential_digest, anchor_commitment, consent digest}
Issuer status_signing key → status list → STATUS_LIST_PUBLISHED (unchanged)
        ▼
Relier verifies all five against one registry snapshot (+ checkpoint consistency) → ACCEPT
```

| Item | Where |
|---|---|
| Public keys | Government issuer key; issuer's `credential_signing` and `status_signing`; platform `trust_log`, `presentation_binding`, `registry_ops`, `trust_root`; relier's one-time HPKE key |
| Registered in | The trust registry (government keys newly, through the existing entry type, plus a snapshot projection) |
| Signed | Government document; issuer's credential; registry receipt and entries; uKYC reuse receipt; status list |
| Hashed | `source_document_digest`, `credential_digest`, `version_digest`, `capture_digest`, list digests |
| Committed (salted) | Claims, document digests, evidence cores |
| In PostgreSQL | Digests, commitments, fingerprints, references, receipts, status, key metadata |
| In institution systems | Government document, video, claim values, salts, signed credential |
| In the registry | Keys, institutions, credential digests (covering anchor commitments), status-list digests, government keys |
| Later in the decentralized layer | Checkpoint heads, credential digests, anchor commitments directly, issuer keys |

**Hard limit:** the government signature covers the whole document, so verifying it means the relier sees
every field of that document. Selective disclosure applies to the issuer's claims, not to the government
root, unless sources sign per field (OD-3).

## 14. Holder / wallet removal

| Function | Today | Replacement |
|---|---|---|
| Consent | Holder page, platform cookie | Consent captured in the institution's app, recorded as an artefact (`REUSE_AUTHORIZATION`), plus source OTP as proof of control |
| Presence | Capture challenge on the holder page; 1:1 vs stored template | Relier's own short-video liveness, matched to the government document photo |
| Choosing a credential | Share code from the issuer | uKYC resolution plus the relier's `relying` policy |
| Receipt binding (P2.4) | Holder device key | uKYC reuse receipt bound to the relier's nonce and one-time key; device keys deprecated |

Steps: feature flag so new flows never create holder sessions, share codes, request codes or device keys;
holder routes answer `410 GONE` for new transfers but stay readable for legacy consents and links;
code and tables kept for audit until legacy reliance links reach retention; re-walk TH-06, TH-08, TH-09,
TH-20.

## 15. PostgreSQL schema changes

```
D. TARGET POSTGRESQL MODEL (uKYC)
identity_anchors ─1:n─ anchor_resolution_keys
       │1:n
identity_blocks (+anchor_id, +custody_mode) ─1:n─ identity_block_versions
       │                                              (+version_digest, +source_document_digests,
       │                                               +evidence_digests; claims_ct NULL in INSTITUTION)
       ├─ ovd_records (+source_document_digest, +document_issuer_key_id, +custody_mode; claims/material NULL)
       ├─ evidence (unchanged)            institution_object_refs (uKYC object ↔ institution ref + digest)
       ├─ credentials (+custody_mode, +credential_schema_version; signed_bytes NULL in INSTITUTION)
       │     ├─ credential_documents / credential_evidence (unchanged)
       │     └─ credential_status_events, status_lists (unchanged)
       ├─ consents (+consent types, +artefact_digest, +captured_by)
       ├─ reuse_requests ─ authorizations (reused, new context) ─ reliance_links/basis (basis → reuse_request)
       ├─ anchor_publications (seam)      custody_migrations (migration ledger)
       └─ institution_storage_endpoints (store kind, URL, mTLS identity; registered with admin key)
registry_* / signing_keys / document_issuer_keys: schema unchanged (document_issuer_keys fed from registry)
```

| Current table | Purpose now | Target purpose | Action | Data moves? | New table? | Risk |
|---|---|---|---|---|---|---|
| `tenants`, `institutions`, `api_principals` | Tenancy | Same | KEEP | No | `institution_storage_endpoints` | Low |
| `identity_blocks` | Per-institution block | Pairwise relationship to an anchor | MODIFY (+`anchor_id`, `custody_mode`) | No | `identity_anchors`, `anchor_resolution_keys` | Medium |
| `identity_block_versions` | Encrypted claims + refs | Anchor content | MODIFY (claims NULL in new mode; +digests) | Legacy claims → institution (stage 5) | — | High |
| `ovd_records` | Metadata + encrypted claims | Metadata + digest + ref | MODIFY | Legacy claims → institution | `institution_object_refs` | Medium |
| `raw_document_materials` + blob | Raw documents | Legacy only | DEPRECATE (no new writes) | Yes (stage 5), then shred | `custody_migrations` | Medium |
| `evidence`, `evidence_status_events` | Results, provenance | Same | KEEP | No | — | Low |
| `verification_sessions`, `verification_checks`, `decisions`, `score_*` | Orchestration, decisions | Same | KEEP | No | — | Low |
| `capture_challenges` | Holder capture challenge | Challenge for institution capture (INITIAL_KYC / REUSE) | MODIFY (context) | No | — | Low |
| `holder_biometric_references` | Encrypted templates | None | DEPRECATE (expire/destroy) | No (destroyed on expiry) | — | Low |
| `consents` | Holder/institution consent | + institution-captured reuse consent | MODIFY | No | — | Medium (legal, OD-9) |
| `issuance_jobs` | Orchestration | Same; output to institution store | KEEP | No | — | Low |
| `credentials` | Bytes + metadata | Metadata + digest | MODIFY (`signed_bytes` NULL in new mode) | Legacy bytes → issuer (stage 5) | — | Medium |
| `credential_disclosures` | Encrypted openings | Legacy only | DEPRECATE | Yes, then shred | — | Medium |
| `credential_documents`, `credential_evidence` | Ref + commitment | Same | KEEP | No | — | Low |
| `credential_status_events`, `status_list*` | Status | Same | KEEP | No | — | Low |
| `credential_transfer_sessions`, `authorizations`, `deliveries`, `delivery_pushes` | Holder transfer | Legacy; `authorizations` reused for release | REPLACE (by `reuse_requests`); KEEP FOR AUDIT | No | `reuse_requests` | Medium |
| `delivered_claims`, `change_deliveries` | Claims sealed to relier | Legacy only | DEPRECATE | Relier keeps its copy; platform copy shredded | — | Low |
| `holder_sessions`, `share_codes`, `request_codes`, `holder_device_keys`, `holder_device_challenges` | Holder channel | None | DEPRECATE; KEEP FOR AUDIT | No | — | Low |
| `reliance_links`, `reliance_routes`, `reliance_link_basis`, `reliance_link_events` | Pairwise reliance | Same (basis → reuse request) | KEEP / small MODIFY | No | — | Low |
| `kyc_changes`, `change_notifications`, `change_propagations`, `propagation_dependents`, `kyc_change_credentials` | Change propagation | Same; retrieval brokered | MODIFY | No | — | Medium |
| `institution_notices`, `review_tasks`, `webhook_*` | Notices, tasks, webhooks | Same | KEEP | No | — | Low |
| `registry_entries`, `registry_receipts`, `registry_checkpoints`, `registry_nonces`, `signing_keys` | Trust registry | Same | KEEP (unchanged) | No | `anchor_publications` (seam) | Low |
| `document_issuer_keys` | Directly inserted | Projection of registry entries | MODIFY (writer only) | No | — | Low |
| `wrapped_deks`, `kek_epochs` | Platform DEKs | Legacy data, HMAC keys | KEEP | No | — | Low |
| `audit_*`, `domain_events`, `outbox*`, `idempotency_keys`, `dependent_states` | Kernel | Same | KEEP | No | — | Low |

Integrity is enforced with CHECK constraints: `custody_mode = 'INSTITUTION'` implies `claims_ct`,
`material_id` and `signed_bytes` are NULL. The `schemacheck` PII test is extended to match.

## 16. Storage interfaces / adapters

New package `internal/institution`; the domain depends on interfaces only.

| Interface | Methods (sketch) | Adapters |
|---|---|---|
| `InstitutionDocumentStore` | `Put(ctx, inst, sessionRef, SignedDocument) (Ref, Digest)`, `Locate(ref) Digest` | Mock (in-memory per institution), HTTP (mTLS, like `agentclient`), PlatformLegacy (wraps `ovd.Materials`) |
| `InstitutionCaptureStore` | `Grant(ctx, inst, captureRef, digest, ttl)`, `Fetch(grant)` | Mock, HTTP |
| `InstitutionCredentialStore` | `Store(ctx, inst, SignedCredential, Openings) Ref`, `Release(ctx, ReleaseAuthorization) HPKEPackage` | Mock, HTTP, PlatformLegacy |
| `InstitutionClaimsSource` | `Claims(ctx, inst, blockRef)` for issuance and CDD | Mock, HTTP |
| `IdentityAnchorService` | `Activate`, `AppendVersion`, `VersionDigest` | Refactored `identityblock` |
| `IdentityResolutionService` | `Resolve(signedDoc) (anchor, candidates)` | Domain |
| `SignatureVerificationService` | `VerifySourceDocument`, `VerifyCredential`, `VerifyReceipt`, `VerifyStatus`, `VerifyReuseReceipt` | `internal/verifier` (extended, still domain/DB-free) |
| `AnchorPublisher` | `Publish(versionDigest) PublicationRef` | CredentialEmbed now; RegistryEntry / Ledger later |
| Consent, Verification, Evidence, TrustRegistry | Existing packages | Unchanged interfaces; new consent types |

**Mock institutions:** one binary, `cmd/institution-node`, run as N instances (signing-agent pattern).
Config: `INSTITUTION_ID`, `NAME` (Apex Bank, Nova Finance), its own database (`ukyc_inst_apex`,
`ukyc_inst_nova`), blob directory, keyring/OpenBao namespace (reusing `keyprovider` with owner = itself),
listen address, mTLS. Tables per instance: `inst_customers`, `inst_accounts`, `inst_kyc_records`,
`inst_documents`, `inst_captures`, `inst_credentials`, `inst_openings`. Serves store APIs to uKYC and a
customer-app simulator for drills. Unit tests use in-memory mocks; drills use real instances.

## 17. API changes

| Current API | Role now | Target role | Action | New API |
|---|---|---|---|---|
| `POST /verification-sessions/{id}/ovd-sources` | uKYC pulls and stores | Pulls, verifies in memory, pushes to institution | Modify | — |
| — | — | Institution submits a signed document | — | `POST /verification-sessions/{id}/ovd-submissions` |
| `POST /verification-sessions/{id}/captures` | Ref + digest | Same + store locator | Keep | — |
| `GET /ovds/{id}`, `POST /ovds/{id}/claims:read` | Decrypt claims | Metadata; claims:read legacy only (`409 CUSTODY_INSTITUTION`) | Modify | — |
| `/identity-blocks/{id}` + lifecycle | Block, lifecycle | Same; adds `version_digest` | Keep | — |
| `/identity-blocks/{id}/claims:read` | Decrypt claims | Legacy only | Deprecate | — |
| `/identity-blocks/{id}/changes` | Change with values | Values supplied; fingerprints checked | Modify | — |
| `POST /verification-sessions/{id}/issuance-jobs` | Assemble from block claims | Body carries values; output to store | Modify | — |
| `GET /credentials/{id}` | Bytes | Metadata, digest, status (bytes legacy only) | Modify | — |
| `/credentials/{id}/suspend\|reinstate\|revoke` | Status | Same | Keep | — |
| `/credentials/{id}/share-codes`, `/holder/*` | Holder channel | Frozen | Deprecate (410 for new) | — |
| `/credential-transfer-sessions*`, `/delivery:retrieve` | Holder transfer | Legacy only | Replace | `POST /reuse-requests`, `GET /reuse-requests/{id}`, `GET /reuse-requests/{id}/package`, `POST /reuse-requests/{id}/acceptance` |
| `/change-notifications/*/retrieve` | Sealed claims from uKYC | Brokered release from the issuer's store | Modify | — |
| `/verification-sessions/{id}/consents`, `/consents/{id}` | Consent | + `REUSE_AUTHORIZATION`, artefact digest | Modify | — |
| `/reliance-links*`, `/notices*`, `/review-tasks*`, `/evidence/*/invalidate`, `/webhook-endpoints*` | Graph, notices | Unchanged | Keep | — |
| `/trust/*`, `/admin/trust/*`, status lists | Registry | Unchanged | Keep | `POST /admin/trust/document-issuer-keys` (existing entry type) |
| — | — | Institution registers its stores | — | `POST /institution-storage-endpoints` |
| — | — | Store side (served by the institution node) | — | `PUT /documents`, `POST /captures/grants`, `PUT /credentials`, `POST /credentials/release` |

## 18. Trust registry compatibility

Unchanged: `registry_entries`, `registry_receipts`, `registry_checkpoints`, signing keys, log,
checkpoints, projection rules, reconcile.

Minimal compatibility work: write `DOCUMENT_ISSUER_KEY_CHANGED` through governance and project it into
`document_issuer_keys` and `snapshot.Snapshot`; verifier accepts credential schema v2.

Deferred: an `IDENTITY_ANCHOR_COMMITTED` entry type, co-signed checkpoints, any ledger. Until then
anchors are covered through `CREDENTIAL_LOGGED`; a relationship with no credential has no registry
trace (OD-12).

## 19. Migration strategy

```
H. MIGRATION
 Stage 1 additive schema + interfaces (no behaviour change)
 Stage 2 government verifiability (credential v2, registry government keys) — all tenants
 Stage 3 flagged tenants → INSTITUTION custody for new records (dual-read everywhere)
 Stage 4 reuse v2 live; holder flows frozen for new transfers
 Stage 5 historical export: custody_migrations — decrypt under RETENTION_EXPORT (existing purpose) →
         push to the institution store → institution returns digest → match → MIGRATED → grace period
 Stage 6 crypto-shred platform copies (existing purge + DEK destroy; epoch KEKs make backups
         unrecoverable within epoch + backup window)
 Stage 7 remove legacy writers; legacy readers kept until retention ends; audit kept
```

Nothing is deleted before stage 6, and every moved row is recorded with its verified digest.

## 20. Security / privacy impact

| Requirement | Current | Change |
|---|---|---|
| Institution-controlled keys | Platform keyring/OpenBao, KEK per institution | Institution store uses its own KMS; uKYC keeps keys for legacy data and HMAC/digest keys only |
| Platform key custody | Gateway digest keyring still in files (open at Gate 2) | Resolution and digest keys in OpenBao before resolution goes live |
| Encryption at rest | Envelope encryption, platform KEKs | Institution owns it; uKYC holds nothing to encrypt in new modes |
| Government signature | Checked once at intake | Plain digest commitment, registered keys, relier re-checks |
| Institution signature | Agent-signed and receipted | Unchanged; v2 payload |
| Authenticity / freshness | Verifier + status lists | Unchanged; reuse receipt adds nonce and expiry |
| Identity binding | Template 1:1 on the holder page | Relier's live match to the government photo; capture digest in evidence |
| Replay | `rp_nonce`, single-use authorizations | Same on reuse requests; release authorization single-use, short-lived, bound to the one-time key |
| Consent | Holder page | Institution-captured artefact + source OTP; artefact digest in the reuse receipt |
| Tenant isolation | Application authz + BOLA, no RLS | Unchanged; new routes in BOLA; store calls authenticated by per-institution mTLS identity |
| Audit | Per-tenant chains | New audit types: resolution, release, reuse, migration |
| Retention / deletion / shredding | Platform purge + epoch KEKs | Institution owns retention of its data; migrated legacy shredded |
| New risks | — | Resolution oracle (source OTP); dishonest issuer store (commitments catch it); issuer unavailable (OD-5); platform-side linkability (documented) |

## 21. Testing strategy

- Unit: each adapter against a contract suite run on Mock and HTTP adapters; verifier v2 with a negative
  case for each check (tampered government signature, digest mismatch, revoked or compromised issuer key,
  wrong anchor, revoked status, extra unauthorized opening).
- Schema: CHECK constraints for custody modes; `schemacheck` PII scan proving no claim columns in
  institution mode.
- BOLA: every new route. Verifier isolation extended to v2.
- Drill `scripts/drills/reuse-institutions.sh`: two `institution-node` instances, real gateway, agents and
  OpenBao; asserts Nova never touches Apex's database, uKYC's database and blob directory hold no claim
  values or documents for new records, the package is unreadable to uKYC, Apex's store logs no Nova
  identity.
- Migration: dual-read, export with digest verification, historical credential verification before and
  after, crypto-shred.
- Threat walk: new rows for the resolution oracle, store compromise, store unavailability; TH-06, 08, 09,
  17, 20 updated.

## 22. Backward compatibility

Historical credentials stay verifiable (digests in the registry, v1 verifier kept; after migration the
bytes are at the issuer and verification is identical). Existing blocks stay readable through
`PLATFORM_LEGACY` adapters. Legacy reliance links, notices and change propagation keep working in legacy
mode. Holder data is frozen, not removed. Mixed custody per institution is allowed during transition.

## 23. Implementation phases

| # | Step | Depends on | Size |
|---|---|---|---|
| 0 | ADRs, roadmap amendment, OD-1 … OD-14 | Gate 2 | S |
| 1 | Government verifiability: `source_document_digest`, government key registry entries, snapshot projection, credential v2, verifier v2 | 0 | M |
| 2 | `internal/institution` interfaces, mocks, `cmd/institution-node`, `institution_storage_endpoints` | 0 | L |
| 3 | Additive schema: `custody_mode`, `institution_object_refs`, `anchor_publications`, `custody_migrations`, CHECKs | 0 | S |
| 4 | OVD intake core (synchronous document checks), `/ovd-sources` institution mode, `/ovd-submissions` | 1, 2, 3 | L |
| 5 | Capture store, in-memory grant, no new templates | 2 | M |
| 6 | Block versions as anchors; CDD / KYC change from institution-supplied values | 4 | L |
| 7 | Issuance in institution custody | 6 | M |
| 8 | Identity anchors + resolution keys | 4, 6 | M |
| 9 | Reuse v2: requests, consent type, brokered HPKE release, reuse receipt, acceptance → relier block + link | 1, 7, 8 | XL |
| 10 | KYC change propagation via brokered release | 9 | M |
| 11 | Freeze holder flows | 9 | S |
| 12 | Historical export and verification | 7, 9 | L |
| 13 | Crypto-shred migrated platform copies; retire legacy writers | 12 | M |
| — | Deferred: anchor entry type, consortium layer, real video liveness (P1.12) | — | — |

Sizes: S a day or two, M a few days, L a week or more, XL a sprint.

## 24. Files / modules to change

| Area | Files |
|---|---|
| OVD intake | `internal/domain/ovd/records.go` (`Receive`), `material.go` (legacy), `providers.go:142`, `verifier.go`, `internal/api/sessions.go`, `internal/api/handlers.go` (`DocumentSource`) |
| Blocks | `internal/domain/identityblock/blocks.go` (`Activate`, `AppendVersion`, insert at `:339`), `read.go:79`, `claims.go` |
| Credentials | `internal/domain/credential/assemble.go` (`draft` `:276`, `:327`, disclosures insert `:228`), `issuer.go:649`, `dependent.go:153`, `internal/portable/portable.go`, `internal/crypto/commit` |
| Verifier | `internal/verifier/verifier.go`, `delivery.go`, `internal/snapshot` |
| Registry (minimal) | `internal/domain/trust/projection.go`, a governance method writing `EntryDocumentIssuerKeyChanged`, `internal/devwiring/devwiring.go:67` |
| Transfer / reuse | `internal/domain/transfer/deliver.go` (`:348`, `:428`), `update.go:294,360`, `internal/domain/reuse/onboard.go` |
| Biometrics | `internal/domain/biometricref` (freeze), `internal/domain/transfer/verify.go` (capture checks reused) |
| Keys / digests | `internal/crypto/digest` (resolution purpose), `internal/crypto/keyprovider/purpose.go`, `internal/crypto/hpke` |
| Holder | `internal/api/holder*.go`, `holderpage.go`, `routes.go` |
| Wiring | `internal/service/service.go`, `sweeps.go`, `internal/testenv` |
| New | `internal/institution/*`, `internal/institutionclient`, `cmd/institution-node`, migrations 000050+, `scripts/drills/reuse-institutions.sh` |
| Contract | `packages/shared-schemas/openapi/ukyc.yaml` |

## 25. Risks / open decisions

| ID | Decision or risk |
|---|---|
| **OD-1** | **Phase rule.** This re-sequences Phase 4 (mock institutions) and Phase 5 (resolution, cross-institution reuse) ahead of Phase 3. Needs ADRs and the product owner's amendment of `identity-gateway-roadmap.md`, after Gate 2 |
| OD-2 | Default intake mode: `/ovd-sources` (uKYC pulls) or `/ovd-submissions` (institution pulls) |
| OD-3 | The government signature covers the whole document, so the relier sees every field of it |
| OD-4 | Which government identifiers feed the resolution index; resolution key custody; merge policy |
| OD-5 | Issuer availability: an offline, closed or past-retention issuer store means reuse fails. Accept, or escrow |
| OD-6 | Who runs video liveness: uKYC in memory (recommended) or the institution submitting signed evidence. Real liveness is P1.12 |
| OD-7 | Whether uKYC keeps `signed_bytes` (no PII) as a cache; the target says no |
| OD-8 | Migrate legacy records, or let them age out under retention |
| OD-9 | Legal basis for institution-captured consent plus source OTP without a holder channel |
| OD-10 | Whether the issuer may see counts of releases (TH-19's blind-issuer property) |
| OD-11 | Anchor backfill for legacy blocks requires decrypting claims (new purpose of use), or anchors for new blocks only |
| OD-12 | Relationships without a credential have no registry trace until an anchor entry type exists |
| OD-13 | Institution store authentication: mTLS identity registered with the institution admin key co-signature |
| OD-14 | uKYC still processes personal data briefly; fully institution-side verification is a later option |

## 26. Recommended final architecture

Institutions hold customers, government-signed documents, short videos, claim values and salts, signed
credentials and evidence detail, under their own keys, behind the three store interfaces. uKYC holds an
internal identity anchor with pairwise relationships, block versions made only of fingerprints, digests,
commitments and references sealed by `version_digest`, credential digest/status/receipt/lineage,
consent and reuse metadata, the reliance graph and audit, and brokers sealed releases it cannot read. The
trust registry stays as it is, newly carrying government keys through its existing entry type and
covering anchor commitments through credential digests, with the `AnchorPublisher` seam ready for Phase
5. A relier accepts reuse only after verifying the government signature, the original institution's
signature and receipt, the uKYC anchor attestation and the credential status.

---

## Answers to the critical questions

1. **Raw documents** — the institution's document store; uKYC keeps a reference and digest.
2. **Raw KYC videos** — the institution's capture store; uKYC sees them in memory only.
3. **Biometric templates** — none for new flows; legacy templates frozen and expiring.
4. **Claim values** — the institution's store; uKYC keeps HMAC fingerprints.
5. **Full credential** — the issuer's credential store.
6. **Credential openings** — the issuer's credential store.
7. **uKYC PostgreSQL** — anchors, relationships, fingerprints, digests, commitments, references, OVD and
   evidence metadata, credential digest and status, consents, reuse requests, reliance graph, audit,
   registry.
8. **Identity block** — lifecycle and the pairwise `subject_reference`; versions with claim names,
   fingerprints, government document digests and issuer key ids, evidence digests, references,
   `version_digest`.
9. **Current trust registry** — what it holds today plus government issuer keys via
   `DOCUMENT_ISSUER_KEY_CHANGED`; anchor commitments covered inside credential digests.
10. **Future decentralized layer** — checkpoint heads, credential digests, anchor commitments, issuer keys;
    digests only.
11. **`/ovd-sources`** — still pulls, but verifies in memory, pushes to the institution store and keeps
    metadata only; `/ovd-submissions` added.
12. **Verifying a government-signed document** — government signature with the issuer key from the
    registry snapshot, then the issuer's document commitment opened against SHA-256 of the document the
    relier holds.
13. **Verifying the original institution's signature** — `verifier.Verify`: the credential key at the
    receipt's log position, plus the registry receipt.
14. **Verifying the uKYC anchor** — the credential's `anchor_commitment` equals the value in uKYC's
    reuse receipt signed with the `presentation_binding` key.
15. **Reuse without a holder app** — institution-captured consent, source OTP, the relier's own video
    liveness and photo match, uKYC resolution and brokered release.
16. **Relier never sees the issuer's customer data** — only authorized openings, sealed to its one-time
    key; no database access; no customer ids shared.
17. **Only authorized information** — uKYC-signed release authorization scopes claims; the issuer's store
    returns only those; commitments expose any extra or substituted value.
18. **Platform → institution custody for credentials** — the `custody_migrations` export with digest
    verification, then crypto-shredding after a grace period.
19. **Historical credentials verifiable** — yes; digests in the registry, v1 verifier kept.
20. **Existing blocks readable during migration** — yes, via `PLATFORM_LEGACY` adapters.
21. **New tables** — `identity_anchors`, `anchor_resolution_keys`, `institution_object_refs`,
    `institution_storage_endpoints`, `reuse_requests`, `anchor_publications`, `custody_migrations`.
22. **Obsolete for new writes** — `raw_document_materials`, `credential_disclosures`, `delivered_claims`,
    `change_deliveries`, `holder_biometric_references`, `credential_transfer_sessions`,
    `holder_sessions`, `share_codes`, `request_codes`, `holder_device_keys`, `holder_device_challenges`;
    all kept for legacy and audit.
23. **Interfaces** — `InstitutionDocumentStore`, `InstitutionCaptureStore`, `InstitutionCredentialStore`,
    `InstitutionClaimsSource`, `IdentityResolutionService`, `AnchorPublisher`, verifier v2 functions.
24. **Buildable without the blockchain layer** — steps 1–13; only the government key entries and snapshot
    projection touch the registry, using what it already has.
25. **Deferred to the decentralized phase** — direct anchor entries, co-signed checkpoints, any ledger,
    multi-party governance of resolution keys.
