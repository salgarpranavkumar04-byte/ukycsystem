# uKYC Phase 1 — Encryption Architecture

> **Status:** Accepted 2026-09-16 — implementation baseline; crypto library in Phase 1A; materialisation in Phase 1B. See [README](README.md).
> Related: [ADR-010](adr/ADR-010-aes-256-gcm-confidentiality-boundary.md).

## 22. AES Encryption

### 22.1 What AES-256-GCM Provides and What It Does Not

| Property | AES-256-GCM provides it? | If not, provided by |
|---|---|---|
| Confidentiality of stored sensitive payloads | **Yes** | — |
| Integrity of ciphertext + associated context (tamper ⇒ decryption fails) | **Yes** (authenticated encryption; AAD binding) | — |
| Issuer authenticity ("Bank A issued this") | **No** | Bank A's Ed25519 signature ([06 §20](06-signatures-trust-registry-keys.md#20-bank-signature-architecture)) |
| Authorization to use or disclose data | **No** | Consent + authorization ([08](08-consent-authorization-revocation.md)) |
| Secure delivery to a party without a shared key | **No** | Phase 1: in-platform materialisation; Phase 2: HPKE ([§22.11](#2211-transfer-delivery-and-materialisation)) |
| Protection against the platform operator | **No** in Phase 1 (keyring files are on the host) | OpenBao Transit (Phase 2), KMS/HSM (Phase 6) |

### 22.2 Sensitive Payload Classes

| Class | Examples | Owner KEK (institution, purpose) | DEK granularity | AAD `object_type` | Lifecycle |
|---|---|---|---|---|---|
| **C1 Raw document material** | OVD image/PDF/XML, utility bill scan | (verifying institution, `document`) | One DEK per material object; chunked | `raw_document_material` | [30.8](10-state-machines.md#308-raw-document-material) — retained then crypto-shredded |
| **C2 OVD normalised claims** | Name, DOB, document number, address, issuing authority fields | (verifying institution, `pii`) | One DEK per OVD record | `ovd_record` | Lives with OVD record |
| **C3 Identity Block claim set** | Verified claim values per block version | (owning institution, `pii`) | One DEK per block version | `identity_block_version` | Immutable per version |
| **C4 Holder biometric reference** | Face template (embedding), template metadata | (owning institution, `biometric`) | One DEK per reference | `holder_biometric_reference` | [30.10](10-state-machines.md#3010-holder-biometric-reference) — max age, destroyed on revoke |
| **C5 Credential disclosure material** | Per-claim values + 128-bit salts behind PortableCredential commitments | (issuing institution, `pii`) | One DEK per credential | `credential_disclosures` | Lives with credential record |
| **C6 Delivered claims** | Disclosed values + salts materialised to the relying party | (relying institution, `pii`) | One DEK per delivery | `delivered_claims` | Relier's custody and retention |
| **C7 Capture material** | Frames or video for holder verification / initial liveness | (platform, `biometric_ephemeral`) | One DEK per capture; TTL ≤ 15 min | `capture` | Destroyed after evaluation; never retained in Phase 1 |
| **C8 Provider raw responses** (when retention is configured) | Stand-in or provider response bodies | (verifying institution, `document`) | One DEK per evidence | `evidence_raw` | With evidence retention |

Not encrypted at the application layer (integrity or PII-free by design):

- Signed PortableCredential bytes: they contain commitments, not claim values ([04 §14](04-credential-and-presentation.md#14-credential-architecture)).
- Registry entries, receipts, status lists.
- Audit records: PII-free, with HMAC payload digests ([11 §32](11-events-audit-data-model-cache.md#32-audit-model)).

Transport encryption (TLS) and disk encryption are additional, not substitutes.

### 22.3 Key Hierarchy

```mermaid
flowchart TB
  C["Custody root<br/>Phase 1: per-institution keyring files (SECRETS_PATH)<br/>Phase 2: OpenBao Transit<br/>Phase 6: cloud KMS / HSM"]
  C --> K1["KEK (inst A, pii, v3)"]
  C --> K2["KEK (inst A, biometric, v1)"]
  C --> K3["KEK (inst A, document, v2)"]
  C --> K4["KEK (inst B, pii, v1)"]
  C --> K5["KEK (platform, biometric_ephemeral, v1)"]
  K1 --> D1["wrapped DEK per object<br/>(wrapped_deks row)"]
  K2 --> D2["wrapped DEK per template"]
  K3 --> D3["wrapped DEK per raw material"]
  K4 --> D4["wrapped DEK per delivery"]
  K5 --> D5["wrapped DEK per capture"]
  D1 --> E1["AES-256-GCM ciphertext<br/>C2, C3, C5"]
  D2 --> E2["C4"]
  D3 --> E3["C1, C8"]
  D4 --> E4["C6"]
  D5 --> E5["C7"]
```

- KEKs are **per institution and per purpose**. Isolating the `biometric` and `document` purposes
  allows stricter unwrap policy and independent shredding.
- KEK material never enters PostgreSQL. The database stores only wrapped DEKs and KEK *references*
  (`kek_id`, `kek_version`).
- One keyring directory per institution (`SECRETS_PATH/keyring/<institution_id>/<purpose>/v<N>.key`,
  32 random bytes, mode `0400`) makes the Phase 2 move to per-institution OpenBao mounts mechanical.
  A single shared keyring file is explicitly rejected (no isolation).

### 22.4 Envelope Format

**Encrypted value** (stored in a `bytea`/JSONB column or blob store):

```json
{
  "v": 1,
  "alg": "A256GCM",
  "aad_profile": "ukyc/aad/data/v1",
  "dek_id": "dek_01J…",
  "nonce": "base64url(96-bit)",
  "ct": "base64url(ciphertext || 128-bit tag)"
}
```

**Wrapped DEK** (`wrapped_deks` table):

| Column | Notes |
|---|---|
| `dek_id` | PK |
| `owner_institution_id` | Owner of the KEK |
| `purpose` | `pii` / `biometric` / `document` / `biometric_ephemeral` |
| `kek_id`, `kek_version` | Reference only |
| `wrap_alg` | `A256GCM` |
| `wrap_nonce`, `wrapped_key` | AES-256-GCM of the 32-byte DEK under the KEK |
| `created_at` | — |
| `destroyed_at` | Set on crypto-shred; `wrapped_key` overwritten with zero-length value |

**Associated data (AAD) is split** so that KEK rotation never requires re-encrypting data:

| AAD | Canonical content (JCS) | Binds against |
|---|---|---|
| **Data AAD** `ukyc/aad/data/v1` | `{p, tenant_id, institution_id, object_type, object_id, field, schema_version, dek_id}` | Swapping ciphertext between rows, fields, tenants, institutions, object types, or schema versions; using the wrong DEK. |
| **Wrap AAD** `ukyc/aad/wrap/v1` | `{p, dek_id, owner_institution_id, purpose, kek_id, kek_version}` | Moving a wrapped DEK to another owner or purpose; unwrapping under the wrong KEK version. |

The KEK version is deliberately **not** part of the data AAD. Rewrapping a DEK under a new KEK leaves
all ciphertext valid.

### 22.5 Nonce and Usage Rules

| Rule | Detail |
|---|---|
| Nonce | 96-bit, from `crypto/rand` for **every** encryption operation (data and wrap). Never derived from counters or timestamps for single-shot values. |
| Entropy failure | If `crypto/rand` returns an error, the operation fails closed. There is no fallback. |
| Per-DEK usage | One DEK per object; a DEK encrypts at most one value per `(object_id, field)` except for chunked streams. Re-encrypting a changed value uses a fresh DEK (new object version). |
| Chunked streams (C1, C7) | STREAM construction. The file is split into 64 KiB chunks; nonce = 64-bit random prefix per object ‖ 32-bit big-endian chunk counter; chunk AAD = data AAD ‖ `chunk_index` ‖ `is_final`. Truncation, reordering and extension fail. |
| Tag | 128-bit (Go default). Truncated tags are not permitted. |
| Decryption failure | Returns an error with no partial plaintext (Go `cipher.AEAD.Open`). Logged as `DECRYPTION_FAILED` with object reference only. Repeated failures on one object raise an integrity alert. |
| Plaintext handling | Plaintext buffers are scoped to the request, never logged, never cached in Valkey, and zeroed where practical after use. |

### 22.6 KeyProvider Contract

```go
type KEKPurpose string // pii | biometric | document | biometric_ephemeral

type WrappedDEK struct {
    DEKID, OwnerInstitutionID string
    Purpose                   KEKPurpose
    KEKID                     string
    KEKVersion                int
    WrapNonce, WrappedKey     []byte
}

type DecryptAuthorization struct {
    Principal       string   // tenant principal or platform service identity
    InstitutionID   string   // institution on whose behalf data is used
    PurposeOfUse    string   // see §22.7
    ObjectType      string
    ObjectID        string
    BasisRef        string   // e.g. authorization id, session id
    RequestID       string
}

type KeyProvider interface {
    WrapDEK(ctx context.Context, owner string, purpose KEKPurpose, dekID string, dek []byte) (WrappedDEK, error)
    UnwrapDEK(ctx context.Context, w WrappedDEK, authz DecryptAuthorization) ([]byte, error)
    RewrapDEK(ctx context.Context, w WrappedDEK) (WrappedDEK, error) // to current KEK version
    CurrentKEK(ctx context.Context, owner string, purpose KEKPurpose) (kekID string, version int, err error)
}
```

| Implementation | Phase | Notes |
|---|---|---|
| `LocalKeyringProvider` | 1 | Reads `SECRETS_PATH/keyring/…`; this is the first real consumer of `SECRETS_PATH` (closes Phase 0 KI-1 for dev). Keyrings are generated by `trustctl keyring init` (dev only). Refuses to start when `ENV=prod`. |
| `OpenBaoTransitProvider` | 2 | Wrap/unwrap via Transit; KEKs never leave OpenBao; per-institution mounts and policies. |
| `KMSProvider` / HSM | 6 | Cloud KMS or PKCS#11. |

### 22.7 Decryption Authorization

Unwrapping is authorised by an explicit **purpose of use**, checked by the domain service *before*
calling `UnwrapDEK` and enforced again inside the provider wrapper. Every unwrap writes an audit record.

| Purpose of use | May unwrap KEK purpose | Allowed principal | Precondition |
|---|---|---|---|
| `CDD_REVIEW` | `pii`, `document` of own institution | Owning institution principal | Object belongs to institution; reviewer role |
| `VERIFICATION_PROCESSING` | `document`, `pii` of own institution | Platform service on behalf of the institution | Session non-terminal |
| `ISSUANCE_ASSEMBLY` | `pii` (C3, C5) of issuer | Issuance service | Issuance job `PAYLOAD_ASSEMBLED` pending |
| `HOLDER_MATCH` | `biometric` (C4) of issuer; `biometric_ephemeral` (C7) | Transfer orchestrator | Transfer `HOLDER_VERIFICATION_PENDING`, consent `CAPTURED`, challenge unconsumed |
| `INITIAL_ENROLLMENT` | `biometric_ephemeral` (C7) | Verification orchestrator | Session in liveness/identity stage; reuse-enrollment consent recorded |
| `MATERIALIZATION` | `pii` (C5) of issuer | Delivery service | Authorization `ISSUED`, unexpired; delivery re-checks passed ([10 §30.17](10-state-machines.md#3017-delivery)) |
| `RELIER_ACCESS` | `pii` (C6) of relier | Relying institution principal | Delivery `MATERIALIZED` |
| `RETENTION_EXPORT` | Any of own institution | Institution admin | Legal-hold or regulatory export request (Phase 6 legal review) |

Audit record `DEK_UNWRAPPED` contains `{dek_id, object_type, object_id, purpose_of_use, principal,
basis_ref, request_id}` and no plaintext. Unwraps of `biometric` and `document` keys are rate-limited
per principal; exceeding the limit is an alert.

### 22.8 Rotation

| Rotation | Procedure | Data re-encryption? |
|---|---|---|
| **KEK rotation** (scheduled, 12 months default) | Create KEK `v(N+1)`; new wraps use it; a background job `RewrapDEK`s existing rows in batches (idempotent, resumable); when no rows reference `vN`, destroy `vN` (keyring file deleted, audit `KEK_DESTROYED`). | No |
| **DEK rotation** | Only on data change (new object version) or suspected DEK exposure: decrypt with old DEK, encrypt with new DEK, destroy old wrapped DEK, all in one transaction. | Yes (that object) |
| **Emergency KEK rotation** | As scheduled rotation, but rewrap runs to completion immediately; the old KEK is destroyed after completion; the incident assumes all data under that KEK was exposed. | No (rewrap), but exposure is assumed |

### 22.9 Compromise Handling

| Compromise | Assume exposed | Response |
|---|---|---|
| One DEK | That object | Re-encrypt under a new DEK; audit; assess whether the plaintext requires notification (legal review). |
| One KEK (institution, purpose) | All objects of that institution and purpose | Emergency rotation; incident; per-institution notification assessment. |
| Keyring directory of an institution | All purposes of that institution | Emergency rotation of every KEK; same as above. Phase 2 OpenBao removes files from the host. |
| Platform `biometric_ephemeral` KEK | Captures within TTL | Rotate; captures are short-lived and not retained, which limits exposure. |

### 22.10 Temporary Document Encryption, Retention and Purge

- **Encrypt from the first byte.** Uploads stream straight into chunked AES-256-GCM (C1). Raw bytes never
  touch unencrypted disk. Storage is behind a `BlobStore` interface: a local volume in Phase 1, S3-compatible
  object storage later (tech stack: MinIO locally).
- **Retention before purge.** Raw material is not purged on verification. It moves to `RETAINED`
  with `retention_until` derived from the owning Identity Block lifecycle (institution record-keeping
  obligations; **requires legal review (Phase 6)** for exact periods under PMLA and related rules). See
  [30.8](10-state-machines.md#308-raw-document-material).
- **Purge = crypto-shredding.** `PURGE_PENDING → PURGED` deletes the blob, then destroys the wrapped DEK
  (`destroyed_at`, key bytes removed) in the same unit of work, and audits `RAW_MATERIAL_PURGED`.
- **Backups and WAL caveat.** PostgreSQL backups and WAL archives retain wrapped DEKs until backup
  retention expires, so crypto-shredding is complete only when **backup retention < purge SLA**.
  Designed mitigation: raw-material DEKs are wrapped under a monthly **epoch KEK** (`document` purpose,
  `epoch=YYYY-MM`). Destroying an epoch KEK after the longest retention of that epoch shreds every copy
  in every backup. Phase 1 implements per-DEK destroy plus the documented caveat; epoch KEKs are
  implemented with OpenBao in Phase 2.

### 22.11 Transfer Delivery and Materialisation

**Phase 1 (single deployment): in-platform materialisation, no symmetric key sharing.**

1. The delivery service verifies release preconditions ([10 §30.17](10-state-machines.md#3017-delivery)).
2. It unwraps Bank A's C5 DEK under `MATERIALIZATION` and decrypts **only** the claims in the authorization's `disclosed_claims`.
3. It generates a new DEK, encrypts `{claim values, salts}` under the data AAD for `delivered_claims`, and wraps under **Bank B's** `pii` KEK.
4. It writes `delivered_claims` and sets delivery `MATERIALIZED` in one transaction; plaintext buffers are zeroed.
5. Bank B retrieves the plaintext through its own `RELIER_ACCESS` unwrap, and verifies each claim against the salted commitments in Bank A's signed credential ([04 §14](04-credential-and-presentation.md#14-credential-architecture)).

This transfers **custody**: Bank A later crypto-shredding its own copy does not destroy Bank B's
materialised copy, which is governed by Bank B's own retention obligations.

**Phase 2 contract: HPKE push delivery** (tech stack: RFC 9180 via `cloudflare/circl`; not "AES with the bank's public key").

```json
{
  "v": 1,
  "suite": { "kem": "DHKEM(X25519, HKDF-SHA256)", "kdf": "HKDF-SHA256", "aead": "AES-256-GCM" },
  "mode": "base",
  "recipient_institution_id": "inst_B",
  "recipient_key_id": "key_… (purpose hpke_encryption, registry-bound)",
  "info": "ukyc/delivery/v1|<presentation_id>",
  "aad": "JCS({presentation_id, authorization_id, disclosed_claim_names})",
  "enc": "base64url",
  "ct": "base64url"
}
```

Integrity of the claims inside the package comes from Bank A's signed commitments, not from HPKE.
Package origin binding (which delivery produced it) comes from the presentation receipt.

### 22.12 Required Controls Traceability (BL §14)

| Baseline control | Mechanism | Test ([15 §42](15-testing-strategy.md#42-testing-strategy)) |
|---|---|---|
| Unique nonce per encryption | §22.5 random 96-bit; STREAM counters | Property test: 10⁶ encryptions show no repeated `(dek, nonce)`; STREAM chunk-reorder test |
| Modified ciphertext fails | GCM tag + AAD | Bit-flip on `ct`, `nonce`, AAD fields, wrapped key → error |
| Keys never hardcoded | `KeyProvider`; `gosec` / grep CI rule for key literals | CI secret scan; unit test fails when keyring absent |
| Keys not beside plaintext | KEKs outside PostgreSQL; DB holds wrapped DEKs only | Schema test: no KEK columns; container mount test |
| Key version recorded | `wrapped_deks.kek_id/kek_version`; `dek_id` in envelope | Rewrap test keeps ciphertext decryptable |
| Rotation without invalidating history | Split AAD; rewrap job | KEK v1 → v2 rewrap; old rows decrypt; `v1` destroyed only when unreferenced |
| Strict authorization before decryption | §22.7 purpose-of-use | Negative tests per purpose and principal |
| Audit of key and decryption operations | `DEK_UNWRAPPED`, `KEK_ROTATED`, `KEK_DESTROYED`, `RAW_MATERIAL_PURGED` | Audit assertions in integration tests |
| Temporary document staging purged | Raw Material FSM + crypto-shred | Purge test: blob gone, DEK destroyed, decrypt fails |
| *(added)* Ciphertext not swappable across rows or tenants | Data AAD | Swap test between two tenants' rows → error |

### 22.13 Libraries

- Go standard library `crypto/aes`, `crypto/cipher` (GCM), `crypto/rand`, `crypto/sha256`, `crypto/hmac`.
- `golang.org/x/crypto/hkdf` only where derivation is required (none in Phase 1 data paths).
- `cloudflare/circl` HPKE: Phase 2.
- No custom cipher modes beyond the documented STREAM chunking, which uses standard GCM per chunk.
