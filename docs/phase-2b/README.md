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
| 1 | Government-signature verifiability: `source_document_digest`, government keys through the registry's existing entry type, snapshot projection, credential v2, verifier v2 | in progress |
| 2 | `internal/institution` interfaces, mocks, `cmd/institution-node`, storage endpoints | — |
| 3 | Additive custody schema (`custody_mode`, object refs, anchor publications, custody migrations) | — |
| 4 | OVD intake core; `/ovd-sources` in institution mode | — |
| 5 | Capture store, in-memory processing grant, no new templates | — |
| 6 | Block versions as anchors | — |
| 7 | Issuance in institution custody | — |
| 8 | Identity anchors and resolution | — |
| 9 | Reuse v2 | — |
| 10 | KYC change propagation via brokered release | — |
| 11 | Holder flows frozen | — |
| 12 | Historical export | — |
| 13 | Crypto-shred migrated copies; retire legacy writers | — |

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
