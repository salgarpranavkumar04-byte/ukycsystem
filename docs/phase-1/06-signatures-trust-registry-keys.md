# uKYC Phase 1 — Bank Signatures, Trust Registry and Keys

> **Status:** Accepted 2026-09-16 — implementation baseline; Phase 1B scope (contracts and crypto library land in 1A). See [README](README.md).
> Related: [ADR-008](adr/ADR-008-bank-a-signs-bank-b-verifies.md), [ADR-009](adr/ADR-009-public-key-trust-registry.md),
> [ADR-018](adr/ADR-018-institution-signing-agent-custody.md), [ADR-019](adr/ADR-019-issuance-receipts-and-signed-status-lists.md).

**Non-negotiable preserved:** Bank A's private key signs Bank A's credential. Bank B verifies it
with Bank A's public key, resolved through the trust registry by issuer + `key_id` + log position.
No platform-wide key signs credentials or status lists, and no public key embedded in a credential is
ever trusted.

## 20. Bank Signature Architecture

### 20.1 Algorithm and Canonical Form

| Decision | Choice | Rationale |
|---|---|---|
| Signature algorithm | **Ed25519** (RFC 8032, pure), Go `crypto/ed25519` | Deterministic (no per-signature nonce to get wrong), small keys and signatures, stdlib, already named in the tech stack. |
| Algorithm agility | `alg` is a property of the **registry key record**. The verifier allowlist in Phase 1 is `{Ed25519}`. | Prevents algorithm-substitution and downgrade (the verifier never trusts `alg` from the artefact). ECDSA P-256 can be added later for HSM compatibility without changing artefact shape. |
| Canonicalisation | **RFC 8785 JSON Canonicalization Scheme (JCS)** over a domain-separated signing object | Deterministic bytes from JSON, without introducing JWS/COSE stacks in Phase 1. **No claim** of compatibility with any W3C Data Integrity cryptosuite: that would require implementing the exact proof construction. |
| Hash | SHA-256 | For digests in receipts, status lists, commitments and audit chains. |

**Signing object.** Every signature in the system is over the JCS bytes of:

```json
{
  "ctx": "ukyc/credential/v1",
  "hdr": {
    "typ": "PortableCredential",
    "issuer_institution_id": "inst_01J…",
    "key_id": "key_01J…",
    "alg": "Ed25519"
  },
  "payload": { "…": "artefact body" }
}
```

- `ctx` is a **domain-separation tag**. A signature for one context can never be replayed as another (for example, a status list signature reinterpreted as a credential).
- `hdr` is **inside** the signed bytes, so `key_id`, issuer and `typ` cannot be substituted.
- The verifier compares `hdr.alg` with the registry's `alg` for `key_id`; a mismatch is `INVALID`.

**Strict JSON profile** (enforced by `crypto/canonjson` on both signing and verification):

| Rule | Why |
|---|---|
| Reject duplicate object keys (Go's `encoding/json` silently keeps the last one; a strict decoder is mandatory). | Parser-differential attacks. |
| No floating-point numbers. Integers must satisfy \|n\| < 2^53; anything else is a string. | JCS number serialisation pitfalls; cross-language determinism. |
| Timestamps are RFC 3339 UTC strings with second precision and `Z` suffix. | One representation per instant. |
| Strings are NFC-normalised **at assembly time only**. The verifier never normalises; it re-canonicalises and **byte-compares** with the received bytes and rejects anything non-canonical. | Normalisation on verify would accept multiple encodings of "the same" payload. |
| Absent optional fields are omitted, never `null`. | One encoding per value. |
| Binary values are base64url without padding. | One encoding per value. |
| Maximum nesting depth 16; maximum document size 64 KiB for credentials. | Resource exhaustion. |

### 20.2 Contexts and Key Purposes

Every key has exactly one **purpose**. A purpose may sign only its listed contexts. The signing agent
and the verifier both enforce this table.

| Context (`ctx`) | Artefact | Signed by (key purpose) | Holder of key | Verified by |
|---|---|---|---|---|
| `ukyc/credential/v1` | PortableCredential | Institution `credential_signing` | Institution signing agent | Relying party verifier |
| `ukyc/status-list/v1` | Credential status list | Institution `status_signing` | Institution signing agent | Relying party verifier |
| `ukyc/key-registration-pop/v1` | Proof of possession for a new key | The new key itself | Institution signing agent | Trust registry |
| `ukyc/institution-cosign/v1` | Institution approval of a registry action | Institution `institution_admin` | Institution signing agent | Trust registry, verifier |
| `ukyc/registry-entry/v1` | Trust registry entry | Platform `registry_ops` (root-certified) | Trust signer | Everyone |
| `ukyc/registry-checkpoint/v1` | Registry checkpoint | Platform `registry_ops` | Trust signer | Everyone |
| `ukyc/audit-checkpoint/v1` | Per-tenant audit chain checkpoint | Platform `registry_ops` | Trust signer | Owning institution |
| `ukyc/issuance-receipt/v1` | Issuance transparency receipt | Platform `trust_log` (root-certified) | Trust signer | Relying party verifier |
| `ukyc/presentation-receipt/v1` | Presentation binding receipt (Phase 1 only) | Platform `presentation_binding` (root-certified) | Trust signer | Relying party |
| `ukyc/root-certification/v1` | Certification of platform online keys | Offline `trust_root` | `trustctl` (developer machine) | Everyone (root public key pinned) |
| `ukyc/source-document/v1` | Stand-in signed OVD source document | `document_issuer` (separate trust list) | DigiLocker-like stand-in | SourceDocumentVerifier |
| *(reserved)* `ukyc/hpke-key-binding/v1` | Binding of an HPKE encryption key | Institution `institution_admin` | Institution signing agent | Phase 2 |

Platform keys (`registry_ops`, `trust_log`, `presentation_binding`) **never** sign credential or
status-list contexts. The issuance receipt attests "this digest was logged at `log_seq`". It does not
attest that the content is true or that Bank A issued it; only Bank A's signature does that.

### 20.3 Institution Signing Agent

Per the product owner's custody decision, each institution's signing keys live in a **separate
signing-agent process** with its own secrets mount. The core never loads, reads or logs them.

```mermaid
sequenceDiagram
  autonumber
  participant ISJ as Issuance job (core)
  participant AG as Signing agent (Bank A)
  participant LOG as Agent signing log (Bank A volume)
  ISJ->>AG: POST /v1/sign (mTLS)<br/>{signing_object_jcs, authorization{job_id, institution_id, requested_by_principal, request_id}}
  AG->>AG: strict parse + re-canonicalise + byte-compare
  AG->>AG: ctx allowed for purpose? hdr.issuer == own institution?<br/>hdr.key_id == own ACTIVE key for purpose?
  AG->>AG: payload validates against schema for ctx (credential v1)?
  AG->>AG: rate limit per institution + per job
  AG->>LOG: append {counter, ctx, sha256(signing_object), job_id, request_id, time, prev_hash}
  AG-->>ISJ: {signature, key_id, agent_counter}
```

| Control | Rule |
|---|---|
| Transport | mTLS with a dev CA. The agent accepts only the core's client certificate; the core accepts only the agent's server certificate for that institution. |
| Context restriction | Rejects any `ctx` not allowed for the key's purpose; rejects `hdr.issuer_institution_id` other than its own. |
| Schema restriction | Validates the payload against the artefact schema. It refuses to sign arbitrary JSON, so it is not a generic signing oracle. |
| Authorization | Requires `job_id` + `request_id` + `requested_by_principal`. The agent records them; Phase 2 adds institution-held approval (OpenBao policy / HSM PIN) so a compromised core cannot request signatures unilaterally. |
| Signing log | Append-only, hash-chained JSONL on the agent's own volume. Exported to the institution. Reconciled daily against issuance receipts in the trust log: any signature without a receipt, or receipt without a signature, is a **key-compromise indicator** ([Key Compromise Procedure](#key-compromise-procedure)). |
| Rate limit | Configurable ceiling per minute and per day; breach refuses and alerts. |
| Key loading | Keys read from `SECRETS_PATH/<institution_id>/` at start-up; file mode `0400`; never logged; zeroised on shutdown where the runtime allows. |
| Environments | Keys carry `environment ∈ {dev, test, prod}`; an agent refuses to sign with a key whose environment ≠ its configured environment. Dev keys are rejected by any non-dev verifier. |
| Failure | Agent unavailable: the issuance job stays `SIGNATURE_PENDING` and retries with backoff; a credential is never exposed unsigned ([10 §30.12](10-state-machines.md#3012-issuance-job)). |

**Phase 1B implementation notes (Sprint 1.4 batch 3)** (`internal/agent`, `internal/agentclient`,
`cmd/signing-agent`).

- **Location.** The agent is a separate binary in the api-gateway module, not its own module: it shares the
  internal canonical-JSON and signing packages. Depguard keeps it out of the domain, the kernel and the
  database.
- **Transport and schemas.** mTLS 1.3 against a development CA. Schemas exist for the registry entry, the
  registry checkpoint, the audit checkpoint and the institution co-signature. Every other context is
  refused until its schema lands.
- **Signing log.** It records the object's SHA-256, never the object, and is fsynced before a signature is
  released.
- **Equivocation.** It is detected by reconciliation, not refused, because a refusal could wedge the
  registry after a failed commit.

**Phase 1B implementation notes (Sprint 1.4 batch 5b)** (agent keys and rotation).

- **Several keys of a purpose.** An institution agent holds every version its keyring still offers. It
  signs with the key a request names, and only in contexts that key's purpose allows. Mid-rotation it
  needs both the ACTIVE key (for the continuity signature) and its successor (for the proof of
  possession).
  - Two contexts a key signs about itself, whatever its purpose: the proof of possession must describe
    exactly that key; the continuity signature must name it as the predecessor of a key of its own
    purpose.
  - Admin keys are not rotated this way (§26.2).
  - A trust agent still holds one key per purpose, because the core finds it by purpose.
    `agentclient.Signer` refuses an ambiguous purpose; `SignerFor` names a key.
- **Local disable and reload.**
  - `trustctl agent disable-key` marks one version disabled in the agent's keyring. The seed stays for
    investigation.
  - The agent re-reads its keyring on SIGHUP and every `AGENT_RELOAD_INTERVAL` (30 s by default). A
    disabled key is gone at the next reload, whatever the registry says (§30.2).
  - A reload that fails leaves the agent holding no keys, refusing everything.
- **Keyring name.** An institution generates its admin key before the registry assigns its institution
  id, so the agent's keyring is kept under a name the institution chooses (`AGENT_KEYRING_NAME`, which
  defaults to `AGENT_INSTITUTION_ID`). Key ids are `<name>.<purpose>.v<N>`, and the registry enforces
  their uniqueness.

### 20.4 Verification Algorithm (Relying Party Verifier)

The verifier lives in the isolated `verifier` module ([01 §5.5](01-overview-scope-principles.md#55-code-module-layout)). Its
inputs are **only**: `credential_bytes`, a `trust.Snapshot` (registry projection at a signed
checkpoint), and status-list bytes. It returns an authenticity verdict; validity (status, time,
assurance) is a separate step ([04 §15](04-credential-and-presentation.md#15-credential-transfer-architecture)).

| Step | Check | Failure → `authenticity` / reason code |
|---|---|---|
| V1 | Strict parse; JCS re-canonicalise; byte-equal to input | `INVALID` / `CRED_NON_CANONICAL` |
| V2 | `ctx == "ukyc/credential/v1"`, `hdr.typ == "PortableCredential"`, schema version supported | `INVALID` / `CRED_WRONG_CONTEXT`, `CRED_SCHEMA_UNSUPPORTED` |
| V3 | Snapshot freshness: checkpoint age ≤ `max_snapshot_age` (default 10 min); checkpoint signature valid under a root-certified `registry_ops` key; chain extends the verifier's last accepted checkpoint (no rollback) | `UNKNOWN` / `TRUST_SNAPSHOT_STALE`; `INVALID` / `TRUST_SNAPSHOT_ROLLBACK` |
| V4 | Issuer institution exists in snapshot, `can_issue` and not REVOKED at receipt `log_seq` | `INVALID` / `ISSUER_NOT_TRUSTED` |
| V5 | `key_id` belongs to issuer, purpose `credential_signing`, environment matches verifier environment, registry `alg == hdr.alg` and is in the allowlist | `INVALID` / `KEY_UNKNOWN`, `KEY_WRONG_PURPOSE`, `KEY_ENV_MISMATCH`, `ALG_MISMATCH` |
| V6 | Ed25519 signature verifies over the signing-object bytes | `INVALID` / `SIGNATURE_INVALID` |
| V7 | Receipt present; receipt signature valid under a root-certified `trust_log` key; `receipt.credential_digest == SHA-256(signing-object bytes)`; `receipt.issuer_institution_id` and `receipt.key_id` equal `hdr` values; `receipt.log_seq ≤ snapshot.checkpoint.tree_size` | `INVALID` / `RECEIPT_MISSING`, `RECEIPT_INVALID`, `RECEIPT_MISMATCH`; `UNKNOWN` / `RECEIPT_AHEAD_OF_SNAPSHOT` |
| V8 | Key signing window by log position: `activated_log_seq ≤ receipt.log_seq` and (`retiring_log_seq` absent or `receipt.log_seq < retiring_log_seq`) | `INVALID` / `KEY_NOT_ACTIVE_AT_ISSUANCE` |
| V9 | Compromise window, if key REVOKED with reason `COMPROMISED`: `log_seq < compromised_since_log_seq` → pass; `compromised_since_log_seq ≤ log_seq < revoked_log_seq` → `SUSPECT`; `log_seq ≥ revoked_log_seq` → `INVALID` | `SUSPECT` / `KEY_COMPROMISE_WINDOW`; `INVALID` / `KEY_REVOKED_AT_ISSUANCE` |
| V10 | All passed | `VALID` |

Revocation with reason `SUPERSEDED` or `ADMINISTRATIVE` does **not** invalidate credentials receipted
while the key was active; it only stops new signatures. `INSTITUTION_REVOKED` invalidates all of that
issuer's credentials from the revocation `log_seq` onward and is evaluated by relying-party policy for
earlier ones ([08 §25](08-consent-authorization-revocation.md#25-revocation)).

Output contract:

```go
type AuthenticityVerdict string // VALID | INVALID | SUSPECT | UNKNOWN

type SignatureVerificationResult struct {
    Verdict            AuthenticityVerdict
    ReasonCodes        []string
    IssuerInstitution  string
    KeyID              string
    ReceiptLogSeq      uint64
    CheckpointSeq      uint64
    VerifierVersion    string
}
```

### 20.5 What Signatures Do Not Provide

| Not provided by the credential signature | Provided by |
|---|---|
| The holder is present and is the subject | Holder verification ([04 §17–18](04-credential-and-presentation.md#17-transfer-time-liveness)) |
| The credential is still ACTIVE | Status list ([08 §25](08-consent-authorization-revocation.md#25-revocation)) |
| Bank B may receive the claims for this purpose | Consent + authorization ([08](08-consent-authorization-revocation.md)) |
| Confidentiality | AES-256-GCM envelope ([07](07-encryption.md)) |
| Bank B should accept this issuer's assurance | Bank B policy ([09 §28](09-scoring-and-policy-boundaries.md#28-policy-boundary)) |
| This presentation is for Bank B and not replayed | Presentation binding ([04 §15](04-credential-and-presentation.md#15-credential-transfer-architecture)) |

## 21. Public-Key Trust Registry

### 21.1 Keys and Roles

| Key | Purpose | Location (Phase 1) | Certified by | Lifetime guidance |
|---|---|---|---|---|
| `trust_root` | Certify platform online keys; root of registry trust | Offline, `trustctl` on developer machine; **public key pinned** in every deployment config (`TRUST_ROOT_PUBKEYS`, list of 1–2 for rollover) | — | Long-lived; rollover by config change |
| `registry_ops` | Sign registry entries and checkpoints | Trust signer | `ROOT_CERTIFICATION` entry signed by root | ≤ 90 days |
| `trust_log` | Sign issuance receipts | Trust signer | Root | ≤ 90 days |
| `presentation_binding` | Sign presentation receipts (Phase 1 platform-trust mechanism) | Trust signer | Root | ≤ 90 days |
| `institution_admin` | Co-sign the institution's own registry actions | Institution signing agent | Governance approval at `INSTITUTION_REGISTERED` | ≤ 2 years |
| `credential_signing` | Sign PortableCredentials | Institution signing agent | Institution admin co-signature + governance approval | ≤ 1 year of signing; verification indefinitely |
| `status_signing` | Sign status lists | Institution signing agent | As above | ≤ 1 year |
| `hpke_encryption` | *(reserved, Phase 2)* receive HPKE-encrypted deliveries | Institution | As above | — |
| `document_issuer` | Sign stand-in source documents | DigiLocker-like stand-in | Separate `DOCUMENT_ISSUER` trust list entries | Dev only |

### 21.2 Registry Structure

A single append-only log with a gapless `log_seq`. It covers institution events, key events, root
certifications, **issuance receipts** and status-list publications. Because key revocation and credential
logging share one sequence, "was this credential logged before the key was compromised?" is a
comparison of integers, not of clocks.

```
entry_hash(n) = SHA-256( entry_hash(n-1) || u64be(log_seq) || entry_type || body_digest )
body_digest   = SHA-256( JCS(body) )
registry_sig  = Ed25519_registry_ops( JCS({ctx:"ukyc/registry-entry/v1", hdr:{…}, payload:{log_seq, prev_entry_hash, entry_type, body_digest}}) )
```

| Entry type | Body (key fields) | Required signatures |
|---|---|---|
| `ROOT_CERTIFICATION` | `certified_key_id`, `purpose ∈ {registry_ops, trust_log, presentation_binding}`, `public_key`, `alg`, `not_before_seq`, `not_after` | `trust_root` |
| `INSTITUTION_REGISTERED` | `institution_id`, display name (non-PII, legal entity), `institution_admin` public key, requested capabilities | Governance approval recorded (admin principal id); `registry_ops` |
| `INSTITUTION_STATUS_CHANGED` | `institution_id`, `from`, `to`, `reason` | Governance + `registry_ops`; institution co-sign when institution-initiated |
| `INSTITUTION_CAPABILITY_CHANGED` | `institution_id`, `can_issue`, `can_rely` | Governance + `registry_ops` |
| `KEY_REGISTERED` | `institution_id`, `key_id`, `purpose`, `alg`, `public_key`, `environment`, `previous_key_id?`, `valid_from`, `valid_until` | PoP by new key; `institution_admin` co-sign; continuity signature by current ACTIVE key of same purpose when available; `registry_ops` |
| `KEY_ACTIVATED` | `key_id` | Governance approval; `registry_ops` |
| `KEY_RETIRING` / `KEY_RETIRED` | `key_id`, `successor_key_id?` | `institution_admin` co-sign; `registry_ops` |
| `KEY_REVOKED` | `key_id`, `revocation_reason`, `compromised_since_log_seq?` | `institution_admin` co-sign **or** governance emergency declaration; `registry_ops` |
| `CREDENTIAL_LOGGED` (issuance receipt) | `credential_digest`, `issuer_institution_id`, `key_id`, `credential_schema_version` — **no subject data** | `trust_log` (receipt returned to issuer) |
| `STATUS_LIST_PUBLISHED` | `issuer_institution_id`, `list_id`, `list_version`, `list_digest` | Issuer `status_signing` on the list; `registry_ops` on the entry |
| `DOCUMENT_ISSUER_KEY_CHANGED` | `document_issuer_id`, `key_id`, `public_key`, `status` | Governance; `registry_ops` (separate namespace; never usable for credentials) |

**Projection tables.** `signing_keys` and `institutions` are *projections* of the log, rebuilt
deterministically from entries. The log is the source of truth.

**Phase 1B implementation notes (Sprint 1.4 batch 1)** (`internal/domain/trust`, migration 000017).

- **Registry id.** Every entry, checkpoint and signed payload names its trust domain (`registry_id`). A
  deployment has exactly one registry. Entries from one domain therefore cannot be replayed into another,
  and tests run their own registries in a shared database.
- **The database admits only a true chain.** An appended entry must carry the next `log_seq`, the previous
  entry's hash, and `entry_hash = SHA-256(prev ‖ u64be(log_seq) ‖ entry_type ‖ body_digest)`, all computed
  by a trigger. Entries and checkpoints are append-only.
- **What only the verifier can check.** The JCS body digest and the `registry_ops` signature. `VerifyEntries`
  and `VerifyCheckpoint` recompute everything from the rows, and trust nothing the database says about
  itself.
- **Locking.** The head lock is taken inside a unit, after the unit's row locks and before the audit chain
  heads written at commit. That keeps one global lock order.
- **Signing inside the transaction.** Entries are signed inside the append's transaction, a deliberate,
  bounded exception to §30.0 rule 7. A position is final only once signed, and an unsigned entry must never
  be visible. A signer that does not answer within its deadline rolls the unit back
  (`ErrSignerUnavailable`).
- **Audit.** Every append and checkpoint is recorded on the platform tenant's audit chain.
- **Tests.** Mutation checks (eight, all caught) and the rewrite tests, layer by layer: an edited body; an
  edited body with every hash recomputed; a log re-signed with the attacker's own key; and a rewrite by the
  `registry_ops` key holder, caught by a checkpoint held from before it.

**Signing key record (projection).** Superset of the baseline fields:

| Field | Notes |
|---|---|
| `institution_id`, `key_id`, `alg`, `public_key` | Baseline fields. |
| `purpose` | New. One of the purposes in §21.1. |
| `environment` | New. `dev` / `test` / `prod`. |
| `status` | FSM [30.2](10-state-machines.md#302-signing-key). |
| `valid_from`, `valid_until` | Informational wall-clock bounds (baseline); enforcement uses log positions. |
| `registered_at`, `revoked_at` | Informational (baseline). |
| `registered_log_seq`, `activated_log_seq`, `retiring_log_seq`, `retired_log_seq`, `revoked_log_seq` | New. Authoritative ordering. |
| `revocation_reason` | New. `SUPERSEDED` / `COMPROMISED` / `INSTITUTION_REVOKED` / `ADMINISTRATIVE`. |
| `compromised_since_log_seq` | New. Incident-estimated start of compromise. |
| `previous_key_id` (baseline `previous_key_reference`), `successor_key_id` | Rotation lineage. |
| `registry_entry_hash` | Hash of the latest entry affecting this key (baseline). |

**Phase 1B implementation notes (Sprint 1.4 batch 2)** (`internal/domain/trust/roots.go`, `trustctl root`,
`trustctl registry`).

- **Pinned roots.** `TRUST_ROOT_PUBKEYS` pins at most two root keys.
- **Certification.** A `ROOT_CERTIFICATION` body is the certification plus the root's signature over it (ctx
  `ukyc/root-certification/v1`).
- **Validity windows.** A key is valid from `max(not_before_seq, the certification's own log_seq)` until any
  `revoked_from_seq`.
- **Enforcement at append.** The registry refuses to append or checkpoint outside that window, or past
  `not_after`.
- **Two-pass verification.** Certifications are collected before entries are verified, so a later revocation
  applies to entries already appended after its cutoff.

**Phase 1B implementation notes (Sprint 1.5 batches 2–3)** (`internal/domain/trust/receipts.go`, migration
000022, `internal/agent/schemas.go`).

- **Agent schemas.** An institution agent signs `ukyc/credential/v1` and `ukyc/status-list/v1`; a trust agent
  signs `ukyc/issuance-receipt/v1`. Each is checked against its schema. An institution agent is bound to its
  environment (`AGENT_ENVIRONMENT`) and refuses a credential for another.
- **Logging a credential.** Under the registry head lock, the registry checks, in order:
  - the credential is canonical and a strict PortableCredential v1;
  - its key is the issuer's `credential_signing` key;
  - the signature verifies under that key;
  - for a credential not yet logged: the key is ACTIVE, within its `valid_until` and in the credential's
    environment, and the issuer is ACTIVE and `can_issue`.
  - Only then does it append `CREDENTIAL_LOGGED` with exactly the four fields above.
- **The receipt.** It is signed by the trust agent's `trust_log` key, which must be root-certified at the
  entry's position.
  - Its payload names `registry_id`, beyond the example in 04 §14.2, so a receipt cannot stand in for another
    deployment's.
  - `logged_at` is the entry's database time.
- **Replays.** Receipts are kept in `registry_receipts`, beside their entry: one per digest, and only for a
  `CREDENTIAL_LOGGED` entry that logged that digest (trigger). Logging the same credential again returns the
  same receipt, even after its key is revoked, because its position is already fixed.
- **Projection.** It re-checks every `CREDENTIAL_LOGGED` from the log alone: a digest logged once, under the
  issuer's ACTIVE `credential_signing` key while the issuer is ACTIVE and may issue. The issuer's signature is
  not in the log (the credential never is), so it is the one check a replay cannot repeat.
- **Reconciliation.** The trust agent's receipt signatures are reconciled like its entries and checkpoints.
  An institution's agent log is reconciled against what the registry holds in its name (T-SIG-15,
  Sprint 1.5 batch 6):
  - a `CREDENTIAL_LOGGED` or `STATUS_LIST_PUBLISHED` its agent never signed is critical;
  - a credential it signed that was never logged is critical, unless it is one of the issuer's recorded
    orphans (an issuance that failed after signing), which is a warning;
  - `trustctl registry reconcile --institution` passes those orphans from the issuer's own jobs.

### 21.3 Checkpoints and Consistency

- The trust signer issues a **checkpoint** every 100 entries or 60 seconds (whichever first):
  `{checkpoint_seq, tree_size = last log_seq, head_hash, issued_at}` signed by `registry_ops`.
- Each tenant's verifier persists its **last accepted checkpoint**. A new snapshot is accepted only
  if its chain extends the last accepted head (the verifier re-hashes entries `(last.tree_size, new.tree_size]`),
  so the operator cannot rewrite history without detection by any tenant that has seen an earlier checkpoint.
- Institutions can **export checkpoints** (`GET /api/v1/trust/registry/checkpoints/latest`) and store
  them outside the platform; Phase 5 adds external witnessing / anchoring.
- Rollback or fork detection raises `TRUST_SNAPSHOT_ROLLBACK`, fails closed (authenticity `INVALID`),
  and pages governance.

### 21.4 Registration and Activation Procedure

1. **Institution onboarding.** Governance admin creates `INSTITUTION_REGISTERED` with the institution's
   `institution_admin` public key, verified out of band. This is the explicit **bootstrap trust in
   governance** for a new institution (documented risk R-TR1 in [17 §46](17-risk-register-and-quality-assessment.md#46-risk-register)).
2. **Key generation.** The institution's agent generates the key pair into its own secrets mount.
3. **Proof of possession.** The new key signs `ukyc/key-registration-pop/v1` over
   `{institution_id, key_id, purpose, alg, public_key, environment, registry_nonce}`. The registry nonce
   is single-use, issued by the registry and stored in PostgreSQL.
4. **Institution co-signature.** `institution_admin` signs `ukyc/institution-cosign/v1` over the same body.
5. **Continuity signature** (rotation only). The current ACTIVE key of the same purpose signs the body.
   If absent (compromise), the emergency path applies: governance declaration plus a rotation delay
   (`effective_from_log_seq ≥ registered_log_seq + delay`). The delay is **modelled in Phase 1 and
   enforced in Phase 2**.
6. **Append `KEY_REGISTERED`**, key status `REGISTERED`.
7. **Governance approval** appends `KEY_ACTIVATED`, key status `ACTIVE`. The agent's configuration reload
   picks up the new active key.

**Monitoring rule.** Each institution's verifier raises an alert when a `KEY_REGISTERED` or `KEY_ACTIVATED`
entry names its own `institution_id` and it did not initiate it (compared against its own agent's
registration log). This detects a rogue registration even though co-signature should prevent it.
*As built (Sprint 1.4 batch 6):* `reconcile.Institution`, run by the institution with
`trustctl registry reconcile --institution <id>` against its own agent's signing log.
- A `KEY_REGISTERED` whose admin co-signature the agent never made is critical.
- So is a `KEY_ACTIVATED` for a key the institution never registered, a co-signed `KEY_REVOKED` it never
  made, and a continuity signature made outside the agent.

**Phase 1B implementation notes (Sprint 1.4 batch 5a)** (`internal/domain/trust/keys.go`, `projection.go`,
`internal/domain/signingkey`, migration 000019).

- **What is signed.** Steps 3–5 sign one **key record**: `{registry_id, institution_id, key_id, purpose,
  alg, public_key, environment, previous_key_id, valid_until, registry_nonce}`.
  - The proof of possession is over the record's fields (`ukyc/key-registration-pop/v1`).
  - The admin co-signature is over the record's digest (`ukyc/institution-cosign/v1`, entry type
    `KEY_REGISTERED`).
  - The continuity signature is over the digest too, under a new context, `ukyc/key-continuity/v1`, by the
    key it names.

  The record names the nonce, so none of the three can be replayed into another registration.
- **The log carries the proof.** `KEY_REGISTERED` holds the record and all three signatures. A
  co-signed revocation holds its record and co-signature. `trust.Project` re-checks every one from the
  entries alone, and refuses a log that does not follow. A key the operator added without the
  institution's admin key does not just go unapproved: the log that contains it fails verification.
- **Continuity rule.** It is required exactly when the institution has an ACTIVE key of the purpose, and
  the record must name that key. With no ACTIVE key (after a compromise), registration needs the admin
  co-signature and governance activation. That is the emergency path: its rotation delay is modelled and
  arrives in Phase 2.
- **Activation.** The predecessor goes to RETIRING in the same unit, `KEY_RETIRING` before `KEY_ACTIVATED`.
  Only the key the co-signed record replaces can be retired this way.
- **Monitoring rule.** Not built yet; batch 6.

**Phase 1B implementation notes (Sprint 1.4 batch 8, correctness pass).**

- **Weak keys are refused.** Every public key that enters the registry is checked: admin keys, key
  records, root certifications and pinned roots, and again by the projection. Non-canonical encodings
  and every point of small order are refused. Under the identity point one fixed signature verifies for
  every message, so such a key would let anyone co-sign for its institution.
- **One key, one owner, one purpose.** A public key or key id appears once in a registry, whether as an
  admin key or a signing key. The check runs under the registry head lock.
- **The emergency path is recorded.** The registry's own finding, not the institution's claim:
  `emergency_path` on a key that replaces a working key without that key's continuity signature.
  Activation waits `EmergencyRotationDelay` positions: modelled at zero in Phase 1, set in Phase 2.
- **Certification renewal.** A platform key may hold several certifications. The registry signs while any
  one covers the position and has not reached `not_after`.
- **`registry_ops` rotation.** The gateway's signer, found by purpose, follows the trust agent's current
  key. After the agent reloads a new key, one append fails and the next is signed with the new key. The
  new key must be root-certified first (`trustctl root certify`, `registry certify`).

### 21.5 Resolution Contract

```go
type Purpose string // credential_signing | status_signing | institution_admin | ...

type Snapshot interface {
    Checkpoint() Checkpoint
    Institution(id string) (InstitutionView, bool)
    // ResolveKey returns the key record and its lifecycle positions; the caller
    // evaluates signing windows against a receipt's log_seq (verifier V8–V9).
    ResolveKey(institutionID, keyID string, purpose Purpose) (KeyView, error)
    PlatformKey(purpose Purpose, keyID string) (KeyView, error) // root-certified keys
}

type SnapshotProvider interface {
    // Latest returns a snapshot at a signed checkpoint that extends the caller's
    // last accepted checkpoint, or an error that must be treated as UNKNOWN/INVALID.
    Latest(ctx context.Context, lastAccepted Checkpoint) (Snapshot, error)
}
```

**Phase 1B implementation notes (Sprint 1.5 batch 7)** (`internal/snapshot`, `internal/verifier`,
`internal/domain/trust/snapshot.go`).

- **The snapshot is values.** `internal/snapshot` depends on the standard library alone (depguard keeps it
  free of the domain and the database). It carries:
  - the signed checkpoint;
  - the headers of the entries since the verifier's last accepted checkpoint (the consistency proof for a
    hash chain);
  - institutions, with their `can_issue` history by position and revocation position;
  - keys, with every lifecycle position;
  - root-certified platform-key windows;
  - every anchored status-list version.
- **The provider.** `trust.SnapshotProvider` verifies the registry from genesis against the pinned roots up
  to its latest checkpoint and projects it. It refuses to serve a registry behind the verifier's last
  checkpoint.
- **What the verifier checks for itself.**
  - The checkpoint's signature, under a root-certified `registry_ops` key, over what the snapshot says.
  - That the checkpoint extends the last one it accepted: a smaller registry, a different head at the same
    size, or links that do not grow from it is `TRUST_SNAPSHOT_ROLLBACK`.
  - Freshness (10 minutes).
  - V1–V10 as §20.4 has them. V1 also refuses strings that are not NFC: the verifier never normalises, so
    it refuses rather than repairs.
  - Issuer capability (V4) and key windows (V8, V9) are judged by the receipt's position.
- **Status (08 §25.2).** The list must be:
  - the issuer's, for the credential's list;
  - a version anchored in the snapshot with exactly these bytes;
  - signed by a `status_signing` key valid at the anchor's position;
  - fresh (15 minutes, and not past its promised next publication);
  - never older than a version this verifier has seen.
- **Validity (§14.4).** `valid_from` and `valid_until` are checked with 60 s of tolerance.
- **Isolation (T-SIG-16).** depguard refuses a direct import of the domain, the database, the kernel or the
  HTTP layer from the verifier or the snapshot. A test refuses one reached through any dependency
  (`go list -deps`). Both were checked by adding such an import.

**Phase 1B implementation notes (Sprint 1.5 batch 8)** (`cmd/trustctl/verify.go`, `trust.SnapshotAt`).

- **A relier's verifier, from outside.** `trustctl credential verify --gateway <url> --credential <file>
  [--state <file>]` runs Bank B's verifier as a separate process. It reads the credential it was handed and
  what the registry's API serves every tenant: the entries, the latest checkpoint and the issuer's status
  list. It verifies the registry from genesis against the pinned roots (`TRUST_ROOT_PUBKEYS`) and prints the
  verdict, status and validity as JSON.
- **A snapshot is its checkpoint's.** `trust.SnapshotAt` builds a snapshot from a checkpoint and the entries
  it covers, wherever they were read. The provider reads them from the database; `trustctl` from the API.
  - Entries past the checkpoint are left out, so a credential logged after it is `UNKNOWN`
    (`RECEIPT_AHEAD_OF_SNAPSHOT`) until a newer checkpoint covers it.
  - Fewer entries than the checkpoint covers is an error, and so is a checkpoint behind the verifier's last.
- **The verifier's state survives a restart.** `Verifier.State` and `Restore` carry the last accepted
  checkpoint and the newest version of each list. `--state` keeps them in a 0600 file between runs, so a
  registry or a list rolled back since the last run is refused. Restoring never moves the verifier back.
- **How soon a relier sees a compromise.** Once a checkpoint covers it: within the registry's checkpoint
  interval (60 s, or 100 entries) and the sweep that issues checkpoints. The issuance drill allows 90 s.

### 21.6 Governance

| Question (BL §33) | Phase 1 answer | Later |
|---|---|---|
| Who is the governance authority for the trust registry? | A **Trust Governance** role operated by the platform; every decision is a signed, logged entry naming the admin principal. It cannot register or rotate an existing institution's keys without that institution's `institution_admin` co-signature, except on the emergency path (logged, delayed from Phase 2). | Phase 5: consortium governance with quorum approvals; institutions run their own agents. |
| Who can activate an institution? | Governance, after out-of-band verification of the legal entity and admin key. | Phase 5: consortium. |
| Who can suspend or revoke an institution? | Governance (logged with reason); institution may request its own suspension. | Quorum. |
| What is the emergency process for a compromised bank signing key? | [Key Compromise Procedure](#key-compromise-procedure). | Phase 2 HSM custody reduces likelihood. |
| What is the emergency process for a compromised platform key? | Root re-certification ([§21.7](#217-platform-key-and-root-compromise)). | — |

### 21.7 Platform Key and Root Compromise

| Compromised key | Blast radius | Response |
|---|---|---|
| `registry_ops` | Forged entries or checkpoints after compromise | Root certifies a new `registry_ops` key; `ROOT_CERTIFICATION` of the old key revoked with `compromised_since_log_seq`. Entries signed by the old key in the window are re-attested by the new key after institution confirmation, or marked disputed. Verifiers reject checkpoints signed by the revoked key after the window. |
| `trust_log` | Forged receipts (credentials still need Bank A's signature) | Same pattern. Credentials with receipts in the window are `SUSPECT` until re-receipted. |
| `presentation_binding` | Forged presentation receipts (replay of a delivered credential to another RP) | Revoke and re-certify. Relying parties re-evaluate deliveries in the window. |
| `trust_root` | Everything anchored in the registry | **Runbook stub:** (1) freeze registry writes; (2) generate a new root offline; (3) distribute the new pinned root to all deployments out of band; (4) re-certify online keys; (5) institutions re-co-sign their key set into a new epoch; (6) verifiers reset last-accepted checkpoints only on an authenticated operator action; (7) post-incident review. Full procedure is a Phase 2 deliverable. |

## 26. Key Rotation

### 26.1 Planned Rotation of an Institution Credential-Signing Key

| Step | Registry entry | Old key state | New key state | Notes |
|---|---|---|---|---|
| 1 | — | `ACTIVE` | generated | Agent generates the new key pair. |
| 2 | `KEY_REGISTERED` (PoP + admin co-sign + continuity signature by old key) | `ACTIVE` | `REGISTERED` | |
| 3 | `KEY_ACTIVATED` (governance) + `KEY_RETIRING(old)` in one registry transaction | `RETIRING` | `ACTIVE` | From here new issuance uses the new key. |
| 4 | — | `RETIRING` | `ACTIVE` | In-flight issuance jobs holding a signing request to the old key complete if their receipt `log_seq` is before `retiring_log_seq`; otherwise they are re-signed with the new key. |
| 5 | `KEY_RETIRED` (after the grace window, default 24 h) | `RETIRED` | `ACTIVE` | The old key remains resolvable for verification indefinitely. |

Credentials receipted while the old key was `ACTIVE` stay `VALID`. Rotation never makes a historical
credential unverifiable (baseline requirement preserved).

### 26.2 Other Rotations

| Key | Rotation rule |
|---|---|
| `status_signing` | Same as credential signing; status lists are re-signed and republished under the new key at the next publication. |
| `institution_admin` | New admin key co-signed by the old admin key plus governance approval; loss of the admin key uses the governance-only emergency path with delay (Phase 2 enforced). *As built (Sprint 1.4 batch 8):* `KEY_REGISTERED` with purpose `institution_admin` and `previous_key_id` naming the current admin key, whose co-signature is the consent (no continuity signature); `KEY_ACTIVATED` by governance switches the institution's admin key in the same unit. The current admin key cannot be revoked; if it is lost or compromised, governance suspends the institution until the Phase 2 emergency path exists. |
| `registry_ops`, `trust_log`, `presentation_binding` | Root certifies the new key; overlap window; old certification expires by `not_after`. |
| `trust_root` | Config rollover. `TRUST_ROOT_PUBKEYS` accepts both old and new during transition; the new root cross-certifies. |
| KEKs and DEKs | See [07 §22](07-encryption.md#22-aes-encryption) (rewrap without re-encrypting data). |
| HMAC audit keys | New `audit_key_version`; the chain continues over HMAC outputs; old versions retained for verification. |

### 26.3 Cadence (policy defaults, configurable)

| Key | Default maximum signing lifetime |
|---|---|
| `credential_signing`, `status_signing` | 12 months |
| `institution_admin` | 24 months |
| Platform online keys | 90 days |
| KEK | 12 months (rewrap) |

## Key Compromise Procedure

Sequence diagram: [13 Flow D](13-end-to-end-flows.md#flow-d-key-compromise).

**Detection sources.** (As built in Sprint 1.4 batch 6: sources 1 and 3 are `internal/reconcile`, run as
the gateway's `signing-log-reconciliation` job for the trust agent, and by `trustctl registry reconcile` for
any agent. Receipts join source 1 with P1.7.)

1. The daily signing-log reconciliation finds a signature without a receipt, or a receipt without a signing-log entry.
2. The agent sees an anomaly: rate-limit breach or schema rejections.
3. An institution's monitor sees an unexpected `KEY_REGISTERED` / `KEY_ACTIVATED` under its id.
4. Institution self-report (host compromise, leaked secrets mount).
5. A relying party reports a credential that is signed but unknown to the issuer.

**Response.**

| # | Action | Actor | Registry / FSM effect | Audit |
|---|---|---|---|---|
| 1 | Declare compromise with an estimated `compromised_since_log_seq`. When unknown, use the earliest plausible position (for example the last reconciled signing-log entry). | Institution admin, or governance on the emergency path | `KEY_REVOKED{reason: COMPROMISED, compromised_since_log_seq}`; key → `REVOKED` | `KEY_COMPROMISE_DECLARED` |
| 2 | Stop issuance with the key: the agent disables it on config reload; in-flight jobs fail or re-queue | Agent, issuance service | Issuance jobs on that key → `FAILED(reason=KEY_REVOKED)` then re-queued | `ISSUANCE_FAILED` |
| 3 | Register and activate a replacement key (emergency path) | Institution admin + governance | `KEY_REGISTERED`, `KEY_ACTIVATED` | `KEY_ROTATED_EMERGENCY` |
| 4 | Classify affected credentials by receipt `log_seq`: `< compromised_since` → VALID; within the window → SUSPECT; `≥ revoked_log_seq` → cannot have a legitimate receipt, so INVALID | Issuer credential service | Report only; no mutation of credentials | `COMPROMISE_IMPACT_ASSESSED` |
| 5 | For SUSPECT credentials, the issuer either re-verifies and **re-issues** under the new key (new `credential_id`, `supersedes`) or **revokes** via the status list | Issuing institution | Credential status events; status list republished | `CREDENTIAL_SUPERSEDED` / `CREDENTIAL_REVOKED` |
| 6 | Notify relying parties holding reliance links to affected lineages, via the status-event router, without revealing reliers to the issuer | Platform router | Reliance links unchanged; RP receives `ISSUER_KEY_COMPROMISE_NOTICE` | `RELIER_NOTIFIED` |
| 7 | Relying parties re-evaluate: policy default for `SUSPECT` is `REJECTED` for new presentations; existing relationships go through the relier's own review | Relying institution | Relier's own sessions / link `SUSPENDED` if policy requires | Relier-side events |
| 8 | Post-incident review; update `compromised_since` if the investigation narrows the window (appended as a new entry, never edited) | Governance + institution | `KEY_COMPROMISE_WINDOW_REVISED` entry | `INCIDENT_CLOSED` |

**Invariant.** An attacker holding a stolen key but lacking the ability to append to the trust log
cannot produce a credential that verifies (V7 requires a receipt). An attacker who can obtain receipts
through a compromised core is detected by signing-log reconciliation, and their credentials fall in the
SUSPECT window once declared.
