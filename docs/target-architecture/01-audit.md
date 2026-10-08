# Architecture Audit — Storage, Ownership, Decentralized Layer

> Read-only audit, 2026-10-08, of `~/dev/ukyc` at `feature/phase-2-sprint-2.1-hardening`, `9f1a828`.
> Every finding is from the migrations, the Go code or the OpenAPI contract. Where something could not
> be confirmed from the code it says **NOT CONFIRMED FROM CURRENT CODE**.

## 1. Executive verdict

**CURRENTLY DIFFERENT DESIGN.**

The code is internally consistent but implements a different model from the target: a **hosted,
multi-tenant custody platform**. Each institution's customer KYC data — raw documents, normalised
claims, biometric templates, full signed credentials, and claims delivered to reliers — is stored
**inside uKYC's own PostgreSQL database and blob store**, encrypted per institution and scoped to a
tenant, but **stored by the platform, under keys the platform operates**.

There is **no decentralized layer**. The "trust registry" is an append-only, hash-chained, signed log in
the same PostgreSQL database, run by the platform. A consortium ledger is roadmap **Phase 5 (locked)**.

What already matches the target: no raw video is ever received; credentials and the registry carry
commitments and digests, not values; there is no global person identifier.

## 2. Current architecture

```
Institution (API key)  ──HTTPS──►  uKYC api-gateway (one Go service)
                                     │
                     ┌───────────────┼──────────────────────────────┐
                     ▼               ▼                              ▼
          PostgreSQL (one DB,   Blob store (one FS,           Key custody (platform-run)
          all tenants, rows     BLOB_PATH, ciphertext)        file keyring or OpenBao;
          carry tenant_id)                                    one KEK per institution+purpose
                     │
           registry_entries / receipts / checkpoints  ← the "trust registry"
           (append-only, hash-chained, signed by the platform's trust agent)

Signing agents (separate processes): sign credentials with institution keys
Holder channel: a platform-hosted web page with a session cookie (not a wallet app)
```

- One application database role, `ukyc_app` (`scripts/db-bootstrap.sql:52`), reads and writes every
  tenant's rows.
- Isolation is in application code: queries filter on `tenant_id`, `internal/authz` denies by default.
  There is **no row-level security** (no `ROW LEVEL SECURITY` / `CREATE POLICY` in any migration).

## 3. Actual data ownership

**A** creates · **B** stores · **C** controls · **D** written to the registry (which is not decentralized).

| Object | A | B | C | D |
|---|---|---|---|---|
| Customer record | No customer or account table exists; the identity block is the KYC record | uKYC DB | Institution via API; platform holds keys | Nothing |
| Identity block | uKYC on a VERIFIED decision | uKYC DB (`identity_blocks`) | Institution-scoped, platform-operated | Nothing |
| Identity claims | uKYC normalises them from the document | uKYC DB, encrypted | Platform unwraps under purpose-of-use | Nothing |
| Raw document | uKYC pulls it from a signed source | uKYC blob store, encrypted | Platform | Nothing |
| Video | Institution / holder channel (outside uKYC) | **Not stored** — only `capture_ref` + digest | Not uKYC | Nothing |
| Biometric template | Provider at enrolment | uKYC DB, encrypted | Platform | Nothing |
| Verification result | uKYC | uKYC DB | Platform | Nothing |
| Credential | uKYC assembles; institution's agent signs | uKYC DB, full signed bytes | Platform stores; issuer revokes | **Digest only** (`CREDENTIAL_LOGGED`) |
| Document / evidence commitment | uKYC | uKYC DB and inside the credential | — | Inside the credential only |
| Consent | uKYC records the holder's or institution's act | uKYC DB | Platform | Nothing |
| Audit record | uKYC | uKYC DB, hash chain per tenant | Tenant acknowledges signed checkpoints | Nothing |

## 4. Actual storage locations

| Item | Table / file | Raw or reference | Encrypted | Scoped | Code |
|---|---|---|---|---|---|
| Identity claims (block) | `identity_block_versions.claims_ct` | Raw, encrypted | AES-GCM, DEK in `wrapped_deks` under the institution's PII KEK | tenant, institution | `domain/identityblock/blocks.go` |
| Claim fingerprints | `identity_block_versions.claim_fingerprints` | HMAC per claim | Keyed | institution | same |
| OVD record and claims | `ovd_records.normalised_claims_ct`, `document_number_masked` (≤4 chars), `document_number_index` (HMAC) | Raw, encrypted | Yes | institution | `domain/ovd/records.go` |
| **Raw document file** | `raw_document_materials` + blob under `BLOB_PATH` | **Raw bytes, encrypted** | Streamed AES-GCM, PurposeDocument KEK | institution | `domain/ovd/material.go:80 Stage`, `internal/blob/fs.go` |
| Video | — | `capture_ref`, `capture_digest`, `duration_ms` only | — | — | OpenAPI `CaptureSubmission` ("Phase 1 carries no media") |
| Capture challenge | `capture_challenges` | Hashes of nonce and visual code, `capture_digest` | — | tenant | `domain/transfer/verify.go` |
| Biometric template | `holder_biometric_references.template_ct` | Raw template, encrypted | Biometric KEK | institution, linked to `block_id` | `domain/biometricref/references.go` |
| Liveness / match results | `evidence` (result, reason codes, `signals` jsonb, model provenance, `input_digest` HMAC) | Results + keyed digest; no media | `signals` not encrypted, holds no media | institution | `domain/verification` |
| Decisions | `decisions` | Outcome, rule, reasons | Not PII | institution | `domain/policy`, `domain/onboarding` |
| **Credential bytes** | `credentials.signed_bytes`, `signature`, `receipt` | **Full signed object** (commitments, not values) | No (portable) | issuer | `domain/credential/assemble.go` |
| Credential openings | `credential_disclosures.disclosures_ct` | Raw values + salts, encrypted | Yes | issuer | same |
| Credential ↔ document | `credential_documents(ovd_id, commitment)` | Reference + 32-byte commitment | — | via issuance job | same |
| Credential ↔ evidence | `credential_evidence(evidence_id, commitment)` | Reference + commitment | — | via issuance job | same |
| Claims delivered to a relier | `delivered_claims.claims_ct`, `change_deliveries.claims_ct` | Raw, encrypted under the **relier's** key | Yes | relier tenant | `domain/transfer/deliver.go:348` |
| Consent | `consents` | Type, version, scope; `standing_claims` names only | No | institution | `domain/consent`, `domain/transfer/consent_ops.go` |
| Audit | `audit_records` (`payload_hmac`, `prev_hash`, `record_hash`) | HMAC of the payload, not the payload | Keyed | chain per tenant | `internal/kernel/audit` |
| Webhook payload | `webhook_deliveries.body` | Event type and route only | Signed | tenant | `internal/webhook` |
| Keys | `wrapped_deks` (wrapped DEKs); KEKs in keyring or OpenBao; signing keys in agents' keyrings or OpenBao | — | — | institution + purpose | `internal/crypto/keyprovider` |
| HSM | — | — | — | — | KMS/HSM is Phase 6 |
| Registry | `registry_entries`, `registry_receipts`, `registry_checkpoints` | Digests and metadata | Signed | platform | `internal/domain/trust` |
| Blockchain / DID / VC registry | **None** | — | — | — | no match in the code |

## 5. Identity block structure

- **Created by** `identityblock.Blocks.Activate` (direct) or `reuse.Onboarding.ActivateBlock` (reuse),
  called by the onboarding orchestrator on a VERIFIED decision (`domain/onboarding/effects.go`).
- **Header** (`identity_blocks`): `subject_reference` (random `subj_<32 hex>`, unique per institution,
  `blocks.go:834`), `lookup_index` (HMAC keyed per institution, `crypto/digest/digest.go:133`),
  lifecycle, CDD and retention dates.
- **Versions** (`identity_block_versions`): **`claims_ct` (encrypted raw claims)**, `claim_fingerprints`,
  `claim_names`, `ovd_record_ids[]` and `evidence_ids[]` (references), source session and decision.
- **Does not contain** documents, video, biometrics or credentials. Biometric references and credentials
  point *to* the block (`holder_biometric_references.block_id`, `credentials.block_id`).

```
verification_sessions ─► verification_checks ─► evidence ─► decisions
        │                                                     │
        ▼                                                     ▼
ovd_records ─► raw_document_materials (blob)        identity_blocks ─► identity_block_versions
                                                              │       (claims_ct, ovd_record_ids, evidence_ids)
                                                              ▼
                                       issuance_jobs ─► credentials (signed_bytes)
                                                              ├─ credential_disclosures (claims_ct)
                                                              ├─ credential_documents (ovd_id, commitment)
                                                              └─ credential_evidence (evidence_id, commitment)
```

Classification — **raw (encrypted):** `claims_ct`, `normalised_claims_ct`, the blob, `template_ct`,
`disclosures_ct`. **Metadata:** states, dates, names. **Reference:** id arrays, foreign keys.
**Hash/commitment:** fingerprints, indexes, commitments. **Signed object:** credential, receipts,
registry entries.

## 6. Document / OVD storage

1. The institution calls `POST /verification-sessions/{id}/ovd-sources` with the holder's consent code.
2. uKYC fetches the signed document through `DocumentSource.Fetch` (`internal/api/handlers.go`).
3. `ovd.Records.Receive` (`records.go:93`) calls `Materials.Stage`: the bytes are streamed and encrypted
   into uKYC's blob store (`blob.FS`, one filesystem for all tenants) and a `raw_document_materials` row
   is written.
4. Normalised claims go to `ovd_records.normalised_claims_ct`, encrypted.

uKYC stores the documents; they are institution-scoped (AAD bound to the institution, that institution's
KEK) but platform-stored and platform-keyed. Credentials never contain a document, only commitments.
`internal/blob/fs.go` says "Phase 2 moves them to object storage behind the same interface" — only
`blob.FS` exists (**NOT CONFIRMED FROM CURRENT CODE** that any other store is planned in code).

## 7. Video / biometric storage

| Step | What the code does |
|---|---|
| Capture | Outside uKYC. **NOT CONFIRMED FROM CURRENT CODE** whether video or photo — no media is received |
| Capture reference | `capture_ref`, `capture_digest` (SHA-256), `duration_ms`; challenge with `min_capture_ms`, `max_capture_ms`, nonce, visual code, `active_sequence` — the shape of a short-video design |
| Upload / storage / frames | **None in uKYC.** Frames appear only as provider-asserted booleans (`SameFramesAsLiveness`, `domain/transfer/presentation.go:58`) |
| Liveness / match | A provider evaluates the reference; only the stand-in exists (`internal/providers/standin`); the real adapter (P1.12) is deferred until after Phase 6 |
| Embedding | `holder_biometric_references.template_ct`, encrypted, stored by uKYC, linked to `block_id`, only under `BIOMETRIC_REUSE_ENROLLMENT` consent |
| Result | `evidence` row |

Reference-based design. The one centralized biometric artefact is the encrypted template, kept for 1:1
holder matching during reuse. Credentials carry only a `HolderBinding` description.

## 8. Credential storage and relationships

Issuance (`domain/credential/assemble.go`, `service/issuance.go`): issuance job → payload built from the
block's claims as commitments → the **institution's signing agent** signs → the registry logs the digest
and returns a receipt → stored.

- **Full credential bytes stored by uKYC** (`credentials.signed_bytes`, `signature`, `receipt`).
- **Claim openings stored by uKYC**, encrypted (`credential_disclosures`).
- **History** — status, supersession, lineage, status lists — all in uKYC tables.
- **The holder never holds it**; the holder channel selects it by share code or request code.
- **The relier receives** the credential, issuance receipt, presentation receipt and only the authorized
  claims with salts (`DeliveryView`), and can verify them against the issuer's signature and the registry
  without uKYC's documents: `internal/verifier` depends on neither the domain nor the database (enforced
  by a test).

Portable means *verifiable*, not *held elsewhere*. **uKYC is the credential repository.**
`credential_documents` / `credential_evidence` hold references and commitments only.

**Finding for the plan:** the document commitment covers `material_digest_hmac`
(`assemble.go:327`), an HMAC under the platform's key — not a plain hash of the government-signed bytes —
and reliers never receive the government-signed document. A relier therefore cannot verify the
government signature itself today.

## 9. "Decentralized" layer

An append-only, hash-chained log of signed entries (`prev_entry_hash`, `entry_hash`, signed by the
platform's `registry_ops` key through the trust agent), signed checkpoints acknowledged by tenants,
an offline root — in `internal/domain/trust`. **Centralized**: one database, one operator.

| Entry | Fields |
|---|---|
| `INSTITUTION_REGISTERED` / `_STATUS_CHANGED` / `_CAPABILITY_CHANGED` | institution id, state, capabilities |
| `KEY_*` | key id, purpose, public key, institution, `log_seq`, emergency delay |
| `CREDENTIAL_LOGGED` (`receipts.go:35`) | `credential_digest`, `issuer_institution_id`, `key_id`, `credential_schema_version` |
| `STATUS_LIST_PUBLISHED` (`statuslists.go:32`) | issuer, list id, version, `list_digest`, key id |
| `DOCUMENT_ISSUER_KEY_CHANGED`, `ROOT_CERTIFICATION` | key metadata — **`DOCUMENT_ISSUER_KEY_CHANGED` is defined but only tests write it**; government keys are inserted straight into `document_issuer_keys` (`devwiring/devwiring.go:67`) and the verifier's snapshot carries none |

| Stored in the registry | |
|---|---|
| Raw documents / video / biometrics / credentials / identity claims / identity block | **NO** |
| Hashes and commitments | **YES** |
| References (key, institution, list ids) | **YES** |

## 10. Cross-institution identity / reuse

- **No global identity.** `subject_reference` is random and per institution; `lookup_index` and
  fingerprints are HMACs that include the institution id.
- **Reuse** is credential transfer (`domain/transfer`, `domain/reuse`): the relier asks for claims →
  the person, on the platform's holder page, opens a holder session, picks the issuer's credential by
  share code, consents, completes a capture challenge plus 1:1 match against the stored template →
  uKYC opens the issuer's `credential_disclosures` and re-seals only the consented claims under the
  relier's key (`delivered_claims`) → the relier gets a `DeliveryView` → a reuse session creates the
  **relier's own block** (`ONBOARDING_REUSE`) → a `reliance_links` row with `issuer_lineage_ref` (HMAC),
  so the issuer never learns who relied.
- **One block per institution**, linked by reliance links, not by a shared identity.

## 11. Holder / wallet dependency

No wallet app and no holder-side credential storage. There is a **holder channel** — `/api/v1/holder/*`,
`/credentials/{id}/share-codes`, tables `holder_sessions`, `share_codes`, `request_codes`,
`holder_device_keys`, `holder_device_challenges`, `holder_biometric_references`, and a development page
(`internal/api/holderpage.go`). It is load-bearing for reuse: consent is the legal basis, the live
capture binds the presentation to the person, and TH-06, TH-08, TH-09 and P2.4 rest on it.

## 12. Institution / tenant isolation

`tenant_id` / `institution_id` on every customer-data table; default-deny `authz`; every route declares
an action (`internal/api/routes.go`); the BOLA suite (`internal/api/bola_test.go`) proves every object
route answers 404 for another tenant's object; AADs and DEKs are bound to the institution; unwrapping is
purpose-gated and audited, with a per-reviewer quota; notices are coarse; reliance is pairwise.

**Institution-scoped: YES. Institution-owned storage: NO** — one database, one role seeing every row,
no RLS, one blob store, platform-operated keys. TH-20 states it: "the platform is trusted for
confidentiality, liveness and presentation binding."

## 13. Current vs target

| Area | Current | Target | Match | Gap |
|---|---|---|---|---|
| Tenancy | tenant/institution ids, authz, BOLA | same | **Yes** | — |
| Customer storage | Block = KYC record, uKYC DB, encrypted | Institution | **No** | moves out |
| Documents | uKYC blob + `ovd_records`, encrypted | Institution | **No** | platform-owned store and keys |
| Video | None; reference only | Institution | **Yes (by absence)** | real provider not built |
| Biometrics | Encrypted template in uKYC | Institution | **No** | `holder_biometric_references` |
| Identity block | Per-institution, holds encrypted claims | Anchor | **Partial** | should hold references/commitments |
| Claims | Four central copies | Institution | **No** | — |
| Evidence | uKYC, no media | Institution as policy requires | **Partial** | results central |
| Credentials | Bytes + openings in uKYC | Institution | **No** | `credentials`, `credential_disclosures` |
| Credential documents | Reference + commitment | same | **Yes** | — |
| Consent | uKYC | unspecified | Partial | — |
| Audit | Per-tenant chain, HMAC payloads | unspecified | **Yes** | — |
| HSM | None | — | **No** | Phase 6 |
| Decentralized layer | Platform signed hash chain | Decentralized anchor | **No** | Phase 5 |
| Identity reuse | Holder-mediated transfer | Resolution without wallet | Different | — |
| Holder / wallet | Required for reuse | None | Different | consent/presence basis |

## 14. Critical answers

1. Raw customer data centrally — **Yes**, encrypted per institution.
2. Raw documents centrally — **Yes**.
3. Raw video centrally — **No**.
4. Biometric data centrally — **Yes**, encrypted templates; no images.
5. Full credentials centrally — **Yes**.
6. Document contents centrally — **Yes**.
7–9. Block contains raw documents / video / biometrics — **No** (references only).
10. Block ↔ credentials — **Yes** (`credentials.block_id`).
11. Credentials ↔ documents — **Yes** (`credential_documents`, `document_commitments[]`).
12. Credentials ↔ evidence — **Yes** (`credential_evidence`, `evidence_commitments[]`).
13. Decentralized infrastructure — none; the central registry holds institution, key, credential-digest
    and status-list-digest entries.
14–16. Registry stores raw PII / documents / credentials — **No / No / No** (digest only).
17. Institution-owned storage supportable — **partly**: the seams exist (`blob.Store`, `KeyProvider`,
    per-institution KEKs); every implementation is platform-run.
18. Institution-controlled documents — possible via the blob interface plus institution keys; not built.
19. Institution-controlled video — already true; uKYC never receives video.
20. Institution-held credentials — not today; delivery and change propagation open
    `credential_disclosures` server-side.
21. One block per institution — **Yes**.
22. Global reusable identity — **No**, by design.
23. Reuse based on holder — **Yes**, the holder channel (not a wallet app).
24. Remove the holder dependency — not without a design change to consent and presence.
25. Changes — see `02-migration-plan.md`.

## 15. Gaps

1. Central concentration of encrypted PII, under keys the platform holds or operates.
2. uKYC is the credential repository.
3. No database-level tenant isolation.
4. The registry is centralized; tampering is detectable, not impossible; the block is not anchored in it.
5. The block is a container, not an anchor.
6. Biometric templates are centralized.
7. Production custody incomplete — the gateway's digest keys are files and the local keyring refuses
   prod (recorded at Gate 2).
8. Government signatures cannot be re-verified by a relier (§8).

## 16. What should not change

Commitment-based credentials; the verifier's independence; the registry's digest-only, signed,
hash-chained, acknowledged discipline; no media intake; envelope encryption with purpose-of-use audit;
pairwise identifiers; coarse notices and PII-free webhooks; HMACed audit payloads; retention and
crypto-shredding including epoch KEKs; the authz and BOLA suites.

## 17. Conclusion

The current backend does **not** implement the target. It is a hosted platform holding each institution's
data for it, encrypted and tenant-scoped, under keys it operates; the identity block is a per-institution
container of encrypted claims; the trust layer is the platform's own signed log, which already holds only
digests and key/institution metadata — the right discipline for the target.
