# uKYC Phase 1 — Overview, Scope and Principles

> **Status:** DRAFT — Phase 1 architecture package ([README](README.md)). Phase 1 is **LOCKED** until the
> Phase 0 gate passes and [ADR-001](adr/ADR-001-advanced-phase-1-core.md) is accepted.

## 1. Executive Summary

uKYC's product proposition is that **KYC performed once by Bank A becomes a reusable, Bank-A-signed,
auditable credential that Bank B can safely rely on after fresh holder verification and explicit,
scoped consent**, without a global customer record and without Bank A learning who relied on it.

The current baseline ([00](00-baseline-critique.md)) states the right principles but its mechanisms do
not deliver them. It has 8 CRITICAL findings, including a split-capture attack on holder binding, an
unanchored trust registry, relying-party-forgeable consent, a relationship-enumeration API, and a
liveness engine that emits decisions from untrained models. This package keeps the principles and
redesigns the mechanisms:

| Area | Redesign (one line) | Detail |
|---|---|---|
| Phasing | Phase 1 splits into **1A** (roadmap's single-institution skeleton, own gate) and **1B** (issuer signing, trust registry, reuse, reliance links, own gate). | [16](16-phase-boundaries-and-roadmap.md), [ADR-001](adr/ADR-001-advanced-phase-1-core.md) |
| Holder binding | One challenge-bound capture produces **two separate evidence records** (liveness, 1:1 holder match) that share a `capture_id`; the match is against Bank A's encrypted, institution-scoped template, never a 1:N search. | [04 §17–18](04-credential-and-presentation.md#17-transfer-time-liveness), [ADR-020](adr/ADR-020-single-capture-holder-verification.md) |
| Issuer authenticity | A per-institution **signing agent** holds Bank A's key; the core never sees it. Registry entries need institution co-signature; the registry has a pinned root and signed checkpoints; credentials embed **issuance receipts** so compromise windows are ordered by log sequence, not signer clocks. | [06](06-signatures-trust-registry-keys.md), [ADR-018](adr/ADR-018-institution-signing-agent-custody.md), [ADR-019](adr/ADR-019-issuance-receipts-and-signed-status-lists.md) |
| Status | Issuer-signed bitstring **status lists** with a freshness bound; stale means UNKNOWN. | [08 §25](08-consent-authorization-revocation.md#25-revocation) |
| Credential | Immutable **IssuerCredentialRecord** (internal: score/tier/decision) versus signed **PortableCredential** (per-claim assurance, methods, time, provenance, salted claim commitments; no score). | [04 §14](04-credential-and-presentation.md#14-credential-architecture), [ADR-022](adr/ADR-022-portable-credential-vs-issuer-record.md) |
| Transfer | Bank B requests *claims*, not a person. The holder engages via a platform-hosted holder flow, selects a credential with an issuer-channel share code, and consents to platform-rendered text. Signature and status are checked **before** biometrics; revocation, key status and consent are re-checked at authorization and delivery. | [04 §15](04-credential-and-presentation.md#15-credential-transfer-architecture) |
| Graph | Identity Blocks are institution-owned (A1). Phase 1 links are **relier-owned, directional, presentation-derived**; the issuer is blind to reliers; there is no traversal API; reliance-based re-issuance is capped. | [02](02-identity-blocks-and-reliance-graph.md), [ADR-021](adr/ADR-021-relier-owned-presentation-derived-links.md) |
| Encryption | AES-256-GCM envelope encryption with split AAD, `KeyProvider` abstraction (local keyring in Phase 1, OpenBao Phase 2, KMS/HSM Phase 6); delivery re-encrypts into Bank B custody; HPKE is a Phase 2 contract. | [07](07-encryption.md) |
| ML boundary | **Liveness Provider Contract v1**: stateless, signals only, mandatory provenance and `provider_class`; engine change list; the core applies versioned thresholds. | [05](05-liveness-engine-integration.md), [ADR-024](adr/ADR-024-liveness-provider-contract-v1.md) |
| Scoring | Contract plus deterministic `score-stub-v0`; hard gates evaluated outside scoring; mathematics deferred. | [09](09-scoring-and-policy-boundaries.md), [ADR-014](adr/ADR-014-scoring-engine-deferred-design.md) |
| Kernel | Static Go transition tables; optimistic concurrency; state change + domain event + audit record + outbox in one transaction; per-tenant hash-chained audit. | [10 §30.0](10-state-machines.md#300-kernel-rules-and-legend), [ADR-025](adr/ADR-025-static-fsm-tables-and-transactional-audit.md) |

**Honest trust position for Phase 1** (single deployment hosting all institutions) is in
[§5.3](#53-trust-statement). In short: issuer authenticity is protected by agent-held keys,
co-signed registry entries, receipts and reconcilable signing logs. The platform operator is still
trusted for confidentiality, liveness evaluation and presentation binding. Credential linkability across
relying parties is an accepted, documented Phase 1 risk.

## 2. Phase 1 Objective

**Objective.** Build the complete reusable-KYC core domain — verification, OVDs, evidence, Identity
Blocks, signed credentials, trust-key resolution, status, consent, fresh holder verification, reuse and
reliance links, encryption, authorization and audit — for a **single local deployment hosting multiple
simulated institutions**, with stable contracts for later key custody (Phase 2), real ML (Phase 3),
adversarial mocks (Phase 4), a multi-node trust mesh (Phase 5) and production operations (Phase 6).

**Success statement.**

- **Gate 1A:** A single institution can create a Verification Session, verify OVDs from a
  DigiLocker-like signed-document stand-in (and customer-uploaded documents via
  `INSTITUTION_OSV`), obtain initial liveness and identity evidence from contract-shaped stand-ins, apply
  hard gates, `score-stub-v0` and a versioned policy, and activate a versioned, encrypted Identity Block
  with a PII-free, hash-chained audit trail. Identical inputs yield identical decisions.
- **Gate 1B:** Bank A's signing agent issues an immutable, receipted PortableCredential.
  Bank B, holding only the credential bytes, the registry snapshot and the status list, verifies Bank A's
  signature. A holder engages, consents, and passes single-capture fresh liveness plus a 1:1 holder
  match. Bank B's pre-disclosure policy accepts, claims are materialised into Bank B custody, Bank B
  completes its own reuse onboarding, and a relier-owned reliance link is created. Every failure path
  (invalid signature, revoked/expired/suspect credential, stale status, liveness fail, holder mismatch,
  consent denial or withdrawal, expiry) terminates explicitly and audibly.

## 3. Scope and Non-Goals

### 3.1 In Scope

| Capability | Phase 1A | Phase 1B | Notes |
|---|---|---|---|
| Domain IDs, shared schemas v1, error model, Idempotency-Key | Build | — | Extends Phase 0 schemas ([12](12-api-contract.md)). |
| FSM kernel, audit chain, outbox, tenant API-key auth | Build | — | [10 §30.0](10-state-machines.md#300-kernel-rules-and-legend). |
| Crypto library: strict JSON + JCS, Ed25519, AES-256-GCM envelope, salted commitments, HMAC | Build | — | Vetted Go stdlib / `x/crypto` only. |
| `KeyProvider` with per-institution local keyring | Build | — | Uses `SECRETS_PATH` (resolves KI-1 for dev). |
| Verification Session, Checks, Evidence, OVD Record, Raw Document Material | Build | — | [03](03-verification-ovd-evidence.md). |
| Stand-ins: DigiLocker-like documents, UIDAI-like biometric auth, liveness/match | Build | Extend (transfer) | Dev-only; deterministic fixtures; not Phase 4 scenario injection. |
| Scoring contract + `score-stub-v0`, hard gates, Policy v1, Decision | Build | Extend (pre-disclosure policy) | [09](09-scoring-and-policy-boundaries.md). |
| Identity Block + versions + Holder Biometric Reference | Build | — | [02 §7](02-identity-blocks-and-reliance-graph.md#7-identity-block-architecture). |
| Institution lifecycle, trust registry, root/checkpoints, signing agent | — | Build | [06](06-signatures-trust-registry-keys.md). |
| Issuance jobs, receipts, PortableCredential, status lists | — | Build | [04 §14](04-credential-and-presentation.md#14-credential-architecture). |
| Isolated verifier module | — | Build | depguard-enforced. |
| Holder channel (request code, share code, consent page, capture challenge) | — | Build (API + minimal dev page) | Production UX is later. |
| Credential Transfer Session, Consent, Authorization, Delivery | — | Build | [04 §15](04-credential-and-presentation.md#15-credential-transfer-architecture), [08](08-consent-authorization-revocation.md). |
| Reuse onboarding session, reliance links, status-event routing | — | Build | [02 §8](02-identity-blocks-and-reliance-graph.md#8-identity-block-graph). |
| Liveness Provider Contract v1, HTTP adapter (`UNVALIDATED_MODEL`), conformance tests | Contract | Adapter + tests | Engine refactor happens in the engine's own repo. |

### 3.2 Contract Only in Phase 1 (implemented later)

| Contract | Implemented in | Reason |
|---|---|---|
| HPKE (RFC 9180) push delivery to Bank B's registered encryption key | Phase 2 | Phase 1 delivery is in-platform materialisation; tech stack places HPKE in Phase 2. |
| OpenBao Transit `KeyProvider` | Phase 2 | Tech stack. |
| WebAuthn holder device-key binding (`DEVICE_KEY`) and holder-signed consent | Phase 2 | Replaces platform-signed presentation binding. |
| Registry rotation-delay enforcement and multi-party governance quorum | Phase 2 (delay), Phase 5 (quorum) | Fields modelled in Phase 1. |
| Match-derived links (`PROPOSED`, `MATCH_EVIDENCE_PENDING`), pairwise identifiers, blind indexes | Phase 5 | Privacy-sensitive correlation; roadmap Phase 5. |
| Validated ML models, injection-attack detection, document AI | Phase 3 | Roadmap Phase 3. |
| Adversarial scenario injection (`TIMEOUT`, `REPLAY`, `CONFLICTING_MODELS`, …) | Phase 4 | Roadmap Phase 4. |
| Scoring mathematics (features, weights, calibration) | When scoring is implemented | Product owner decision ([ADR-014](adr/ADR-014-scoring-engine-deferred-design.md)). |

### 3.3 Non-Goals (explicitly not in Phase 1)

- A global customer identifier, global score, or cross-institution search of any kind (attribute or biometric).
- Blockchain / permissioned ledger ([ADR-017](adr/ADR-017-no-premature-blockchain.md)), Kafka, service mesh, Kubernetes.
- HSM/KMS production custody, OpenBao deployment, threshold signing (FROST), BBS+/ZK selective disclosure.
- Production holder UX, mobile SDKs, push webhooks.
- Real UIDAI / DigiLocker / CKYCR integrations (licensing and legal prerequisites).
- Legal or regulatory compliance claims. Items needing counsel are flagged "requires legal review (Phase 6)".

## 4. Design Principles

Baseline principles are kept (B*). Principles added by this review are marked (N*).

| ID | Principle | Enforced by |
|---|---|---|
| B1 | Separate lifecycles; the orchestrator coordinates, domain services own their rules. | [10](10-state-machines.md) |
| B2 | The issuing institution is authoritative for the credential it issued and for its Identity Block and CDD (A1). | [02](02-identity-blocks-and-reliance-graph.md), [06](06-signatures-trust-registry-keys.md) |
| B3 | Credentials are immutable; later presentations create new evidence. | [ADR-015](adr/ADR-015-immutable-historical-credentials.md) |
| B4 | Bank A signs; Bank B verifies with Bank A's registered public key. | [ADR-008](adr/ADR-008-bank-a-signs-bank-b-verifies.md) |
| B5 | Encryption ≠ signature ≠ consent ≠ liveness ≠ holder match ≠ policy. | [14 §40](14-threat-and-privacy-model.md#40-threat-model) property map |
| B6 | The graph is connectivity, not identity truth; no global discoverability; no transitivity. | [ADR-004](adr/ADR-004-identity-block-graph-not-global-record.md), [ADR-005](adr/ADR-005-non-transitive-relationships.md) |
| B7 | UNKNOWN is never silently PASS, FAIL or 0. | [03 §13](03-verification-ovd-evidence.md#13-evidence-architecture) |
| B8 | Scoring and policy are separate; hard gates are not penalties. | [09](09-scoring-and-policy-boundaries.md) |
| B9 | ML produces signals; the core decides. | [ADR-013](adr/ADR-013-ml-engine-separated-from-kyc-policy.md) |
| B10 | PostgreSQL is the authority for security state; caches accelerate only. | [ADR-011](adr/ADR-011-postgresql-authoritative-state.md) |
| N1 | **Verify before you collect.** No biometric capture until the presented credential's signature, receipt and status have passed. | Transfer FSM order |
| N2 | **Same capture, separate assertions.** Liveness and holder match are distinct evidence records produced from one challenge-bound capture. | [ADR-020](adr/ADR-020-single-capture-holder-verification.md) |
| N3 | **The verifier sees only what Bank B would see.** Issuer-authenticity checks run in an isolated module over credential bytes, registry snapshot and status list. | depguard rule, DB role |
| N4 | **Order by log, not by clock.** Security-relevant ordering (issuance vs compromise) uses append-only log sequence numbers. | [ADR-019](adr/ADR-019-issuance-receipts-and-signed-status-lists.md) |
| N5 | **Requests ask for claims, not people.** A relying party never supplies or learns a holder identifier before holder engagement and consent. | [04 §15](04-credential-and-presentation.md#15-credential-transfer-architecture) |
| N6 | **Coarse until verified.** Relying parties see coarse transfer status until holder verification passes (no status oracle). | [12 §34](12-api-contract.md#34-api-contract) projections |
| N7 | **Every artefact names its provider class.** `STAND_IN`, `UNVALIDATED_MODEL` or `VALIDATED`; hard gates refuse the first two outside dev. | [09 §28](09-scoring-and-policy-boundaries.md#28-policy-boundary) |
| N8 | **Salt everything low-entropy.** Commitments and audit hashes are salted or keyed. | [ADR-023](adr/ADR-023-per-claim-salted-commitments.md) |
| N9 | **Security transitions are code, not configuration.** FSM tables are static Go; policy thresholds are versioned configuration. | [ADR-025](adr/ADR-025-static-fsm-tables-and-transactional-audit.md) |
| N10 | **Re-check at the point of release.** Consent, authorization, credential status and key status are re-read from PostgreSQL at authorization and at delivery. | Transfer and Delivery FSMs |
| N11 | **State the trust you actually require.** Each phase publishes which properties depend on trusting the platform operator. | [§5.3](#53-trust-statement) |
| N12 | **Honest stand-ins.** Stand-ins are contract-shaped, deterministic, dev-only and labelled in every evidence record. | [03 Stand-In Providers](03-verification-ovd-evidence.md#stand-in-providers) |

## 5. System Context

### 5.1 Actors

| Actor | Kind | Authenticates via (Phase 1) | May do |
|---|---|---|---|
| **Issuing institution (Bank A)** | Tenant principal | Tenant API key (hashed at rest), scoped to institution | Run verification sessions, own Identity Blocks, request issuance, suspend/revoke own credentials, issue holder share codes, read own audit checkpoints. |
| **Relying institution (Bank B)** | Tenant principal | Tenant API key | Create transfer requests, read coarse/fine transfer projections, retrieve materialised claims, run reuse onboarding, manage own reliance links. |
| **Holder (customer)** | Holder session | One-time request code (from Bank B's channel) plus issuer share code (from Bank A's channel), then live holder verification | Engage a transfer, select a credential, read and give or deny consent, perform capture, withdraw consent. |
| **Institution signing agent** | Service principal | mTLS (dev CA) | Sign domain-tagged payloads for its own institution only; keep signing log. |
| **Trust signer** | Service principal | mTLS | Sign registry entries, checkpoints and issuance receipts (log key). Never signs credentials. |
| **Trust governance admin** | Admin principal | Admin API key + `trustctl` CLI holding the offline root | Approve institution activation and key registration; certify registry-ops keys; declare compromise. |
| **Platform operator** | Operator | Infrastructure access | Operates the deployment. Explicitly *not* trusted for issuer authenticity ([§5.3](#53-trust-statement)). |
| **Providers** | External services | Signed responses (stand-ins), service credentials | Return evidence signals: documents, biometric auth, liveness, 1:1 match. |

### 5.2 Deployment Topology in Phase 1

Local Docker Compose on the development Mac. No cloud compute (per `docs/cloud-development-production-plan.md`).

```mermaid
flowchart LR
  subgraph Channels["Institution and holder channels (simulated)"]
    BA[Bank A client]
    BB[Bank B client]
    H[Holder browser / dev page]
  end

  subgraph Core["uKYC core — services/api-gateway (Go modular monolith)"]
    API[HTTP API + authn/authz]
    ORCH[Orchestrators]
    DOM[Domain services + FSM kernel]
    VER[verifier module<br/>isolated]
    CRY[crypto library]
    HC[holder channel]
  end

  subgraph Trust["Trust boundary: key-holding processes"]
    SA[signing-agent: Bank A<br/>own secrets mount]
    SB[signing-agent: Bank B<br/>own secrets mount]
    TS[trust-signer<br/>registry-ops + log keys]
  end

  subgraph Data["State"]
    PG[(PostgreSQL<br/>authoritative)]
    VK[(Valkey<br/>rate limits, immutable caches)]
    KR[[per-institution keyring files<br/>SECRETS_PATH]]
  end

  subgraph Providers["Providers (dev)"]
    DL[DigiLocker-like stand-in]
    UA[UIDAI-like stand-in]
    LS[Liveness/match stand-in]
    LE[kyc-liveness-system<br/>via HTTP adapter<br/>UNVALIDATED_MODEL, optional]
  end

  BA --> API
  BB --> API
  H --> HC
  API --> ORCH --> DOM
  DOM --> CRY
  DOM --> VER
  DOM --> PG
  API --> VK
  CRY --> KR
  DOM -- "domain-tagged sign requests (mTLS)" --> SA
  DOM -- "domain-tagged sign requests (mTLS)" --> SB
  DOM -- "registry entries, receipts, checkpoints" --> TS
  DOM --> DL
  DOM --> UA
  DOM --> LS
  DOM -.-> LE
```

| Container | Image / binary | Secrets it mounts | Never has |
|---|---|---|---|
| `api-gateway` | `services/api-gateway` | Per-institution KEK keyring files (read-only), HMAC audit keys | Any signing private key, root key |
| `signing-agent-bank-a` | `services/signing-agent` | Bank A `credential_signing`, `status_signing`, `institution_admin` keys | Other institutions' keys, KEKs |
| `signing-agent-bank-b` | `services/signing-agent` | Bank B keys | Bank A keys, KEKs |
| `trust-signer` | `services/signing-agent` in `trust` mode | Registry-ops key (short-lived certificate from root), log key | Root private key, institution keys |
| `postgres` | PostgreSQL 18.x | — | Private keys, KEKs |
| `valkey` | Valkey 9.x | — | Authoritative state |
| `trustctl` (CLI, not a container) | `tools/trustctl` | Offline root key (developer machine only) | — |

### 5.3 Trust Statement

What each Phase 1 security property depends on. "Operator" means someone with full control of the
single deployment (database, containers, secrets mounts).

| Property | Mechanism | Holds against a malicious relying party? | Holds against a malicious operator? | Hardening phase |
|---|---|---|---|---|
| Issuer authenticity (Bank A really issued it) | Agent-held keys, co-signed registry entries, pinned root, signed checkpoints, receipts, signing-log reconciliation | Yes | **Partially.** An operator controlling Bank A's agent container and its secrets mount can sign. The operator cannot silently register a key for Bank A without Bank A's admin co-signature, and forgeries not in Bank A's signing log are detectable at reconciliation. | Phase 2 (HSM/OpenBao), Phase 5 (bank-operated nodes) |
| Credential integrity | Ed25519 over domain-separated JCS | Yes | Yes (cannot modify without key) | — |
| Status freshness and authenticity | Issuer-signed status lists, freshness bound | Yes | Partially (can withhold, causing UNKNOWN, but cannot forge a status) | Phase 5 |
| Confidentiality at rest | AES-256-GCM envelope, per-institution KEKs | Yes | **No.** The operator holds keyring files. | Phase 2 (OpenBao), Phase 6 (KMS/HSM) |
| Liveness / holder match correctness | Challenge-bound capture, provider contract | Yes | **No.** The operator runs the matcher and challenge service. | Phase 2 (device key), Phase 3 (validated models) |
| Presentation binding (this presentation is for this RP, this nonce) | Platform-signed presentation receipt | Yes | **No** | Phase 2 (holder device-key signature) |
| Consent authenticity | Platform-rendered consent bound to holder verification | Yes | **No** | Phase 2 (WebAuthn-signed consent) |
| Graph privacy (issuer blind to reliers) | Relier-owned links, no traversal API, authorization matrix | Yes | **No.** The operator can read all rows. | Phase 5 (pairwise identifiers, separate nodes) |
| Audit tamper-evidence | Per-tenant hash chain, signed checkpoints exported to institutions | Yes | Detectable after checkpoint export; not preventable | Phase 5 (external anchoring) |
| Unlinkability across relying parties | — (not provided) | **No.** `credential_id`, signature bytes and status index are stable correlators. | No | Batch issuance / BBS+ evaluation (Phase 5) |

### 5.4 Tenancy and Institution Model

- **Tenant** = operational isolation and authentication boundary: API principals, rate limits, audit
  chain, billing. Every tenant-owned row carries `tenant_id`, and every query is tenant-scoped.
- **Institution** = legal trust principal: issues credentials, owns Identity Blocks, registers keys,
  relies on credentials.
- **Phase 1 cardinality: exactly one institution per tenant** (`institutions.tenant_id UNIQUE`). The
  columns stay separate so a Phase 5 group structure (several legal entities under one operational
  tenant) is additive.
- **Capabilities** are explicit flags on the institution, granted by governance: `can_issue`,
  `can_rely`. A tenant being ACTIVE does not make its institution a trusted issuer.
- The **platform** is a system tenant (`tenant_id = platform`) owning the trust registry, trust
  signer, holder channel sessions and routing records. It owns no customer data.

### 5.5 Code Module Layout

Modular monolith plus one small key-holding binary. The layout matches the Phase 0 workspace
(`go.work`); new modules are added to it.

```
services/
  api-gateway/                    # existing module; grows the domain
    internal/
      kernel/        fsm, ids, audit, outbox, idempotency, clock, tx
      crypto/        keyprovider, aead, canonjson, sign, commit, hmac
      domain/
        institution/ trust/ verification/ ovd/ identityblock/ biometricref/
        credential/  (issuance, status, statuslist)
        transfer/    consent/ authorization/ delivery/ reliance/
        scoring/     policy/
      verifier/      # isolated: may import only crypto/canonjson, crypto/sign, kernel/ids, trust/snapshot types
      providers/
        standin/     digilockerlike/ uidailike/ livenessmatch/
        livenesshttp/  # adapter to Provider Contract v1
      holderchannel/
      httpapi/       # generated server glue + handlers
  signing-agent/                  # new module; modes: institution | trust
tools/
  trustctl/                       # new module; offline root operations (dev)
packages/shared-schemas/openapi/  # contract source of truth
```

Import rules, enforced by `golangci-lint` `depguard`:

1. `verifier` must not import `domain/*`, `httpapi`, or any DB package. It receives a `trust.Snapshot` and status-list bytes as values.
2. `domain/*` must not import `providers/*` concretely; providers are injected behind interfaces.
3. Only `crypto/keyprovider` reads `SECRETS_PATH`.
4. `providers/standin/*` must not be linked into a binary built without the `dev` build tag.

## 6. Domain Model

### 6.1 Aggregates and Ownership

```mermaid
flowchart TB
  INST[Institution] --> KEY[Signing Key]
  INST --> IB[Identity Block<br/>+ versions]
  INST --> VS[Verification Session]
  VS --> CHK[Verification Check] --> EV[Evidence]
  VS --> OVD[OVD Record] --> RDM[Raw Document Material]
  VS --> SCR[ScoreResult]
  VS --> DEC[Decision]
  IB --> HBR[Holder Biometric Reference]
  IB --> ISS[Issuance Job] --> CRED[Credential<br/>immutable]
  CRED --> CST[Credential status events<br/>+ signed status list]
  TRE[Trust Registry Entry] --> KEY
  CTS[Credential Transfer Session] --> CNS[Consent]
  CTS --> HV[Holder verification evidence<br/>liveness + match]
  CTS --> AUTHZ[Authorization] --> DLV[Delivery]
  DLV --> VS2[Bank B Verification Session<br/>ONBOARDING_REUSE]
  VS2 --> LNK[Reliance Link<br/>owned by Bank B]
  LNK -. opaque lineage ref .-> CRED
```

| Aggregate | Owner / authority | Purpose | FSM |
|---|---|---|---|
| Institution | Trust governance | Legal trust principal; capabilities | [30.1](10-state-machines.md#301-institution) |
| Signing Key | Institution + governance | Public key, purpose, validity, compromise window | [30.2](10-state-machines.md#302-signing-key) |
| Trust Registry Entry | Platform trust signer | Append-only, co-signed record of institution/key events | [30.3](10-state-machines.md#303-trust-registry-entry) |
| Verification Session | Institution | Orchestrates one onboarding (full or reuse) | [30.4](10-state-machines.md#304-verification-session) |
| Verification Check | Institution | One attempt at one check | [30.5](10-state-machines.md#305-verification-check) |
| Evidence | Producing provider (recorded by institution) | Immutable PASS/FAIL/UNKNOWN result with provenance | [30.6](10-state-machines.md#306-evidence) |
| OVD Record | Verifying institution | Verified-document record with normalised claims | [30.7](10-state-machines.md#307-ovd-record) |
| Raw Document Material | Verifying institution | Encrypted original bytes, retention and purge | [30.8](10-state-machines.md#308-raw-document-material) |
| Identity Block | Owning institution (A1) | Versioned, encrypted, institution-scoped identity anchor | [30.9](10-state-machines.md#309-identity-block) |
| Holder Biometric Reference | Owning institution | Encrypted face template for 1:1 holder match | [30.10](10-state-machines.md#3010-holder-biometric-reference) |
| Reliance Link | Relying institution | Directional, presentation-derived edge from relier's block to an issuer credential lineage | [30.11](10-state-machines.md#3011-reliance-link) |
| Issuance Job | Issuing institution | Assemble → sign → receipt → credential | [30.12](10-state-machines.md#3012-issuance-job) |
| Credential | Issuing institution | Immutable signed PortableCredential + internal record; status by events | [30.13](10-state-machines.md#3013-credential) |
| Credential Transfer Session | Platform (on behalf of RP and holder) | One presentation of one credential to one RP for one purpose | [30.14](10-state-machines.md#3014-credential-transfer-session) |
| Consent | Holder (recorded by platform) | Scoped, single-use consent artefact | [30.15](10-state-machines.md#3015-consent) |
| Authorization | Platform | Time-bounded permission to materialise specific claims to a specific RP | [30.16](10-state-machines.md#3016-authorization) |
| Delivery | Platform → relying institution | Materialisation of claims into RP custody | [30.17](10-state-machines.md#3017-delivery) |
| ScoreResult | Scoring engine | Versioned, deterministic output | [30.18](10-state-machines.md#3018-scoreresult) |
| Decision | Policy engine (institution policy) | Outcome with reasons and versions | [30.19](10-state-machines.md#3019-decision) |
| Audit Record / Checkpoint | Tenant audit chain | Tamper-evident PII-free history | [30.20](10-state-machines.md#3020-audit-record-and-checkpoint) |

### 6.2 Identifiers

- Database primary keys are **UUIDv7** (time-ordered, index-friendly). External identifiers are
  **type-prefixed** (`vs_`, `chk_`, `ev_`, `ovd_`, `rdm_`, `ib_`, `hbr_`, `lnk_`, `iss_`, `crd_`,
  `cts_`, `cns_`, `athz_`, `dlv_`, `scr_`, `dec_`, `inst_`, `key_`, `tre_`, `aud_`) and are never
  reused across types.
- **`subject_reference`** is institution-scoped and random. There is no global customer identifier
  anywhere in the schema ([ADR-004](adr/ADR-004-identity-block-graph-not-global-record.md)).
- **Portable identifiers.** A PortableCredential carries `credential_id` (random) and **no**
  `block_id`, `subject_reference` or `tenant_id`. Relying parties interact through `presentation_id`
  (= transfer session external id), never through Bank A's internal ids.
- **Reliance lineage reference.** A relying institution stores an opaque
  `issuer_lineage_ref = HMAC(platform_routing_key, issuer_institution_id || credential_lineage_id)`,
  resolvable only by the platform router for status-event routing ([02 §9](02-identity-blocks-and-reliance-graph.md#9-link-semantics)).

### 6.3 Invariants

| ID | Invariant | Enforced at |
|---|---|---|
| I1 | No credential row exists without a valid issuer signature *and* issuance receipt. | Issuance Job FSM; `credentials` insert only from `COMPLETED` job; DB check constraint on non-null `signature`, `receipt`. |
| I2 | A credential's signed bytes never change. | Runtime DB role has no UPDATE on signed columns; trigger. |
| I3 | No biometric capture is requested for a transfer whose credential has not passed signature, receipt and status validation. | Transfer FSM guard. |
| I4 | Liveness and holder-match evidence used for authorization share one `capture_id` bound to one `challenge_id` of the same transfer session. | Transfer FSM guard; evidence FK constraint. |
| I5 | Consent is `GRANTED` only if holder verification for the same transfer session passed. | Consent FSM guard (same transaction). |
| I6 | Delivery materialises only if, at release time, authorization is `ISSUED` and unexpired, consent is `CONSUMED` (not `WITHDRAWN`), credential status is ACTIVE per a fresh status list, and the signing key is not REVOKED(COMPROMISED) for the receipt's log position. | Delivery FSM guard reading PostgreSQL. |
| I7 | A relying party never receives a holder identifier, issuer block id, or detailed failure reason before `HOLDER_VERIFIED`. | API projection layer + tests. |
| I8 | Evidence with `provider_class ≠ VALIDATED` cannot satisfy a hard gate when `ENV ≠ dev`. | Hard gate catalogue. |
| I9 | Every state change writes a domain event and an audit record in the same transaction. | FSM kernel. |
| I10 | No UPPER_SNAKE state is persisted that is not in the static transition table for its aggregate. | DB CHECK constraint generated from Go tables. |
| I11 | A Reliance Link is created only from a completed `ONBOARDING_REUSE` session at the relying institution. | Reliance service guard; FK to session and transfer. |
| I12 | A credential issued on reliance evidence alone cannot exceed the assurance of the upstream credential and must declare `evidence_basis = RELIANCE`. | Issuance assembly rule ([02 §9](02-identity-blocks-and-reliance-graph.md#9-link-semantics)). |
| I13 | Security-relevant reads (status, consent, nonce, idempotency, key status) never come from Valkey. | Repository interfaces; tests with cache poisoned. |
| I14 | UNKNOWN evidence never contributes as PASS or FAIL; missing required evidence yields `INSUFFICIENT_EVIDENCE`. | Policy engine. |

### 6.4 Glossary

| Term | Meaning in this package |
|---|---|
| **OVD** | Officially Valid Document: a document accepted for KYC identity or address proof. Here, a verified-document *record* plus separately managed raw material. |
| **CDD** | Customer Due Diligence performed and maintained by the owning institution (A1). |
| **Identity Block** | Institution-owned, versioned, encrypted identity anchor and claim set for one customer at one institution. |
| **Holder** | The natural person who is the subject of a credential and presents it. |
| **Issuer / Bank A** | Institution that performed KYC and signed the credential. |
| **Relying party / Bank B** | Institution requesting to rely on an issuer's credential. |
| **PortableCredential** | The signed, immutable artefact a relying party verifies. |
| **IssuerCredentialRecord** | Bank A's internal record of the decision behind a credential (score, tier, decision, versions). |
| **Receipt** | Trust-signer-signed statement that a credential digest was logged at `log_seq`. |
| **Status list** | Issuer-signed bitstring giving the status of many credentials, fetched without revealing which one is checked. |
| **Capture** | One challenge-bound biometric capture session producing frames. |
| **Holder verification** | Liveness evidence plus 1:1 holder-match evidence from one capture. |
| **Presentation** | One Credential Transfer Session: one credential, one RP, one purpose, one nonce. |
| **Materialisation** | Re-encryption of authorised disclosed claims into the relying party's custody. |
| **Reliance Link** | Directional edge from a relier's Identity Block to an opaque issuer credential lineage, created by a completed reuse onboarding. |
| **Provider class** | `STAND_IN`, `UNVALIDATED_MODEL`, `VALIDATED`, recorded on every evidence record. |
| **Stand-in** | Contract-shaped, deterministic, dev-only provider substitute (not a Phase 4 adversarial mock). |
| **Hard gate** | Security assertion whose failure rejects regardless of score. |
| **log_seq** | Monotonic sequence number in the trust log, used for security ordering. |

## 48. Final Architecture Diagram

```mermaid
flowchart TB
  classDef trust fill:#fff4e5,stroke:#b26a00
  classDef data fill:#eef6ff,stroke:#1f5fa8
  classDef ext fill:#f3f3f3,stroke:#666

  subgraph IssuerSide["Bank A (issuer) — tenant"]
    A_API[Bank A client]:::ext
    A_AGENT[Signing agent A<br/>credential_signing, status_signing,<br/>institution_admin keys]:::trust
  end
  subgraph RelierSide["Bank B (relier) — tenant"]
    B_API[Bank B client]:::ext
    B_AGENT[Signing agent B]:::trust
  end
  HOLDER[Holder]:::ext

  subgraph Platform["uKYC core (single deployment, Phase 1)"]
    direction TB
    GW[HTTP API<br/>authn · authz matrix · idempotency · projections]
    subgraph Onboard["Onboarding (Phase 1A)"]
      VSO[Verification orchestrator]
      OVDS[OVD service + SourceDocumentVerifier]
      EVS[Check / Evidence service]
      HG[Hard gates] --> SC[ScoringEngine<br/>score-stub-v0] --> PE[Policy engine v1]
      IBS[Identity Block service<br/>+ biometric reference]
    end
    subgraph Issue["Issuance and trust (Phase 1B)"]
      ISJ[Issuance jobs]
      CST[Credential status + status lists]
      TRG[Trust registry + checkpoints]
      VRF[Verifier module<br/>bytes + snapshot + status list only]
    end
    subgraph Reuse["Reuse (Phase 1B)"]
      HCH[Holder channel<br/>request code · share code · consent page · challenge]
      CTS[Transfer orchestrator]
      CNS[Consent + Authorization]
      DLV[Delivery / materialisation]
      RLS[Reliance links + status-event router]
    end
    KER[FSM kernel · audit chain · outbox]
    CRY[Crypto: JCS · Ed25519 · AES-256-GCM envelope · commitments]
  end

  TS[Trust signer<br/>registry-ops key · log key]:::trust
  ROOT[(Offline root key<br/>trustctl)]:::trust
  PG[(PostgreSQL — authority)]:::data
  VK[(Valkey — rate limits,<br/>immutable caches)]:::data
  KR[[Keyrings per institution]]:::data

  subgraph Prov["Providers (Contract v1)"]
    DLS[DigiLocker-like stand-in]:::ext
    UAS[UIDAI-like stand-in]:::ext
    LMS[Liveness + 1:1 match stand-in]:::ext
    LEN[kyc-liveness-system<br/>UNVALIDATED_MODEL]:::ext
  end

  A_API --> GW
  B_API --> GW
  HOLDER --> HCH
  GW --> VSO & CTS & ISJ & RLS
  VSO --> OVDS & EVS & HG
  PE --> IBS --> ISJ
  ISJ -- sign request --> A_AGENT
  ISJ -- receipt --> TS
  CST -- status list sign --> A_AGENT
  TRG -- entries/checkpoints --> TS
  ROOT -. certifies .-> TS
  CTS --> HCH & VRF & CNS & DLV
  VRF --> TRG & CST
  DLV --> RLS
  OVDS --> DLS
  EVS --> UAS & LMS
  EVS -.-> LEN
  Onboard & Issue & Reuse --> KER --> PG
  CRY --> KR
  GW --> VK
```

Trust boundaries (orange) hold private keys. The core never holds institution signing keys or the
root key. Data stores (blue) hold no private keys. Phase 2 replaces keyring files and agent secret
mounts with OpenBao; Phase 5 moves agents, and optionally verifiers, to institution-operated
infrastructure without changing the contracts.
