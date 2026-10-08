# Phase 2B — Institution Custody & Institution-Driven Reuse

> **Status: IN PROGRESS** from 2026-10-08. Unlocked by the product owner's acceptance of Gate 2 and
> their decision to insert this phase before Phase 3 (roadmap amendment, 2026-10-08).

The plan this phase implements is [`docs/target-architecture/02-migration-plan.md`](../target-architecture/02-migration-plan.md);
the audit it starts from is [`01-audit.md`](../target-architecture/01-audit.md). This file records the
phase's scope, its decisions and its gate.

## Product-owner decisions (2026-10-08)

1. **Gate 2 accepted.** Item 4's open parts — the gateway's digest keyring still on disk, and the OpenBao
   policies separating the core's token from an agent's — move to Phase 6.
2. **Phase 2B is inserted before Phase 3.** Mock institution nodes are pulled forward from Phase 4 and
   identity resolution with cross-institution reuse from Phase 5, only as far as this phase needs them.
   No ledger, no consortium governance.
3. **Initial KYC — the person doing KYC now:** documents come in through `/ovd-sources`. uKYC pulls the
   signed document from the government source, verifies it, and the document ends up in
   institution-controlled storage. (OD-2: `/ovd-sources` is the default; an institution-submits route is
   optional and not in this phase's first steps.)
4. **Reuse at a relying institution:** the relier checks the digital signatures of **both** the
   government (the source document's issuer) **and** the institution that verified the person, before it
   accepts. uKYC's word alone is never the basis.
5. **No holder app, no wallet.** The customer uses the institution's own app.

## Architecture decisions

| ADR | Title |
|---|---|
| [ADR-027](adr/ADR-027-source-signature-verifiability.md) | A relier can verify the government signature itself |
| [ADR-028](adr/ADR-028-institution-held-custody.md) | Institutions hold KYC data and credentials; uKYC holds anchors and metadata |
| [ADR-029](adr/ADR-029-identity-anchor-and-resolution.md) | Identity anchor above per-institution relationships; resolution by government-verified identifiers |
| [ADR-030](adr/ADR-030-institution-mediated-reuse.md) | Reuse is institution-driven and brokered; the holder channel is frozen |

## Steps

The plan's §23, in order. Each step leaves the system working and legacy records readable.

| # | Step | Status |
|---|---|---|
| 1 | Government-signature verifiability: `source_document_digest`, government keys through the registry's existing entry type, snapshot projection, credential v2, verifier v2 | done `ad9a54e` |
| 2 | `internal/institution` interfaces, mocks, `cmd/institution-node`, storage endpoints | done `b80c0c4`, `bc794dc` — in-memory mock and a real node per institution (below) |
| 3 | Additive custody schema (`custody_mode`, object refs, anchor publications, custody migrations) | done `b80c0c4` — `custody_mode` + CHECKs on ovd_records, block versions, credentials |
| 4 | OVD intake core; `/ovd-sources` in institution mode | done `b80c0c4` |
| 5 | Capture store, in-memory processing grant, no new templates | done `bc794dc` — captures in the relier's node storage, encrypted; uKYC reads one through a single-use, one-minute grant and checks its digest; real video liveness is P1.12 |
| 6 | Block versions as anchors | done `b80c0c4` |
| 7 | Issuance in institution custody | done `b80c0c4` |
| 8 | Identity anchors and resolution | done `3e9a8b9` |
| 9 | Reuse v2 | done `3e9a8b9`, `f9a587e`, `aefdd49` — on acceptance the relier gets its pairwise relationship (its record of the person; the claims are in its own node) and an institution reliance on the issuer's lineage |
| 10 | KYC change propagation via brokered release | done `aefdd49` — notices on replace/suspend/revoke; the successor released by the issuer's node to a fresh one-time key under the original consent; change receipt (`ukyc/change-receipt/v1`); `verifier.VerifyChange`; `/api/v1/reuse-notices` |
| 11 | Holder flows frozen | done `3204153` |
| 12 | Historical export | done `45ad3a5` — credentials, document claims, government-signed documents and block claims; decrypted once under `CUSTODY_MIGRATION`, imported, read back, compared, held for grace; requested by the operator, run by the core |
| 13 | Crypto-shred migrated copies; retire legacy writers | done — product-owner decision 2026-10-09 ("you can delete the not in use parts"). After grace, with the institution's copy re-checked against the recorded digest: claims' data keys destroyed (ciphertext in append-only rows unreadable), document material purged (a legal hold blocks it), a credential's bytes removed and the row marked institution-held (000060 permits exactly that transition). Reads route to the node. Platform-custody writers remain only for deployments without institution nodes |

## Built on 2026-10-08, and what is not

Built under the minimal-testing direction (build, vet, the changed packages' tests, two end-to-end tests
in institution custody — `TestInstitutionCustodyLeavesUKYCHoldingNoKYCData` and
`TestARelierReusesAVerificationCheckingBothSignaturesItself` — then `verify.sh` once).

**Not built yet:**
- Step 10 — KYC change propagation still uses the legacy path; under institution custody it needs the
  brokered release.
- Steps 12–13 — historical export of platform-held records and retiring the legacy writers. These touch
  append-only tables (`identity_block_versions`, `ovd_records`' immutable core) and need their own design.
- Reuse acceptance: the relier's own uKYC relationship block and reliance link after a v2 reuse.
- An admin route for government keys (`SetDocumentIssuerKey` exists; only tests and code call it), and
  dev wiring that turns institution custody on in `api-gateway-dev`.
- Real document data: the stand-in government document carries one disclosable claim (R-23), and the
  resolution index uses the source's subject identifier only.
- `issuance_jobs.signing_object` still keeps the signed bytes (commitments only, no claim values).

## Institution nodes (built 2026-10-09)

Each institution runs the same `cmd/institution-node` binary with its own environment:

| Resource | Per institution | Isolation |
|---|---|---|
| PostgreSQL | role and database `ukyc_inst_<slug>`, owned by that role | `REVOKE ALL ON DATABASE … FROM PUBLIC`: no other institution's role, and not uKYC's runtime role, can connect |
| Storage | `<INSTITUTIONS_ROOT>/<slug>/storage` | captures written there, encrypted under the node key |
| Cache | Valkey ACL user `inst_<slug>` | `~<slug>:*` and `&<slug>:*` only, no admin or dangerous commands |
| Key | 32-byte node key in `<slug>/keys` | every content column in the node's database is an envelope under it |
| mTLS | server certificate named by its node id, from one dev CA | the data plane requires a client certificate and admits only CN `ukyc-core` |
| App API | bearer token in `<slug>/secrets/app.token` | the institution's own customers, accounts, captures and KYC records |

- **Control plane** — `institution_runtimes` (000055) records where a node is and how far its provisioning
  got: `db_ref`/`key_namespace` are `file:`/`vault:` references (a CHECK refuses anything else), never a
  password. `internal/provision` is a resumable state machine (PROVISIONING → DATABASE_READY →
  STORAGE_READY → CACHE_READY → KEYS_READY → SERVICES_READY; ACTIVE on governance approval).
- **Automatic provisioning** — `Governance.WithInstitutionNodes` (set when `INSTITUTION_NODES_PKI` is
  configured) creates the runtime row in the registration unit, and approval refuses ACTIVE until the node is
  SERVICES_READY (`INSTITUTION_NODE_NOT_READY`). `cmd/institution-provisioner` sweeps runtimes and resumes
  each from where it stopped; it is the only process with `PROVISIONER_ADMIN_DSN`.
- **Core → node** — `internal/institutionclient` implements `institution.Store` over mTLS, routed by
  `institution_runtimes`; the release protocol (`institution.ReleaseFrom`) is the same code in the mock and
  the node.
- **Demo** — `scripts/demo-institution-nodes.sh` provisions Apex Bank and Nova Finance, starts their nodes,
  runs initial KYC at Apex, reuse at Nova and every separation check (`TestInstitutionNodes`).

## Gate 2B (draft)

- [x] For a new initial KYC, no claim value, raw document, video, template or full credential is stored by
      uKYC — CHECKs on credentials, ovd_records, identity_block_versions and issuance_jobs (000051, 000059);
      `TestInstitutionCustodyLeavesUKYCHoldingNoKYCData`; drill `scripts/drills/institution-nodes.sh`
      (institution intake stages no blob, so there is nothing in the blob store to find).
- [x] Two mock institutions (Apex Bank, Nova Finance) run as separate nodes with separate databases and
      keys; neither can read the other's data — `TestInstitutionNodes` (2026-10-09).
- [x] A reuse at Nova verifies, offline, the government signature, Apex's credential signature and
      registry receipt, the uKYC anchor attestation and the credential status — and each check has a
      failing counterpart that is refused — `TestReuseAsSpecified`, `internal/verifier` tests.
- [x] uKYC cannot read the package Apex releases to Nova; Apex's store does not learn Nova's identity —
      HPKE to Nova's one-time key ("someone else's key" refused); the authorization names a request id
      and a key, never the relier.
- [x] Historical credentials still verify; legacy blocks still read; nothing is deleted before a verified
      export — every platform-custody suite still passes; `TestInstitutionNodes/legacy_migration` asserts
      the legacy rows unchanged after export; nothing is deleted.
- [x] Threat model re-walked (TH-06, 08, 09, 17, 19, 20 and the new resolution and store threats) —
      [`threat-walk.md`](threat-walk.md).
- [ ] `verify.sh`, drills and CI green; documentation as-built; explicit acceptance.
