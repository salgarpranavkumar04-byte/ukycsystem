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
| 2 | `internal/institution` interfaces, mocks, `cmd/institution-node`, storage endpoints | done `b80c0c4` — in-memory mock; `cmd/institution-node` (HTTP) not built |
| 3 | Additive custody schema (`custody_mode`, object refs, anchor publications, custody migrations) | done `b80c0c4` — `custody_mode` + CHECKs on ovd_records, block versions, credentials |
| 4 | OVD intake core; `/ovd-sources` in institution mode | done `b80c0c4` |
| 5 | Capture store, in-memory processing grant, no new templates | not built — captures were already reference-only; real video liveness is P1.12 |
| 6 | Block versions as anchors | done `b80c0c4` |
| 7 | Issuance in institution custody | done `b80c0c4` |
| 8 | Identity anchors and resolution | done `3e9a8b9` |
| 9 | Reuse v2 | done `3e9a8b9`, `f9a587e` — relier block + reliance link on acceptance not built |
| 10 | KYC change propagation via brokered release | — |
| 11 | Holder flows frozen | done `3204153` |
| 12 | Historical export | — |
| 13 | Crypto-shred migrated copies; retire legacy writers | — |

## Built on 2026-10-08, and what is not

Built under the minimal-testing direction (build, vet, the changed packages' tests, two end-to-end tests
in institution custody — `TestInstitutionCustodyLeavesUKYCHoldingNoKYCData` and
`TestARelierReusesAVerificationCheckingBothSignaturesItself` — then `verify.sh` once).

**Not built yet:**
- Step 10 — KYC change propagation still uses the legacy path; under institution custody it needs the
  brokered release.
- Steps 12–13 — historical export of platform-held records and retiring the legacy writers. These touch
  append-only tables (`identity_block_versions`, `ovd_records`' immutable core) and need their own design.
- `cmd/institution-node`: the mock is in-process; a separate HTTP node per institution is not built.
- Reuse acceptance: the relier's own uKYC relationship block and reliance link after a v2 reuse.
- An admin route for government keys (`SetDocumentIssuerKey` exists; only tests and code call it), and
  dev wiring that turns institution custody on in `api-gateway-dev`.
- Real document data: the stand-in government document carries one disclosable claim (R-23), and the
  resolution index uses the source's subject identifier only.
- `issuance_jobs.signing_object` still keeps the signed bytes (commitments only, no claim values).

## Gate 2B (draft)

- [ ] For a new initial KYC, no claim value, raw document, video, template or full credential is stored by
      uKYC — asserted by schema constraints and by a drill inspecting uKYC's database and blob store.
- [ ] Two mock institutions (Apex Bank, Nova Finance) run as separate nodes with separate databases and
      keys; neither can read the other's data.
- [ ] A reuse at Nova verifies, offline, the government signature, Apex's credential signature and
      registry receipt, the uKYC anchor attestation and the credential status — and each check has a
      failing counterpart that is refused.
- [ ] uKYC cannot read the package Apex releases to Nova; Apex's store does not learn Nova's identity.
- [ ] Historical credentials still verify; legacy blocks still read; nothing is deleted before a verified
      export.
- [ ] Threat model re-walked (TH-06, 08, 09, 17, 19, 20 and the new resolution and store threats).
- [ ] `verify.sh`, drills and CI green; documentation as-built; explicit acceptance.
