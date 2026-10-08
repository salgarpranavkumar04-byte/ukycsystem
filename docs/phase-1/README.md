# uKYC Phase 1 — Advanced Reusable-KYC Core: Architecture Package

> **Status: ACCEPTED — this is the implementation baseline for Phase 1.**
> - **Phase 0 gate passed and Phase 1 is unlocked** (2026-09-16). See `docs/phase-status.md`.
> - **ADR-001 to ADR-025 are accepted** (ADR-026, KYC change propagation, is proposed 2026-09-18), including [ADR-001](adr/ADR-001-advanced-phase-1-core.md) (Phase 1A then Phase 1B, building the full advanced core).
> - `docs/identity-gateway-roadmap.md` and `docs/identity-gateway-tech-stack.md` have been amended to match.
> - Implementation progress is tracked in `docs/phase-status.md`; epics are in [16 §44](16-phase-boundaries-and-roadmap.md#44-implementation-roadmap).
> - Last updated: 2026-09-16.

## What This Package Is

A ruthless review and redesign of the *uKYC Phase 1 Advanced Reusable-KYC Core Master Architecture*
baseline, produced to the specification of the *Advanced uKYC Phase 1 Master Architecture Review & Design
Prompt*. It:

1. critiques the current baseline, the earlier baseline (including the product owner's reviewer notes
   A1/A2), the `kyc-liveness-system` engine code and the Phase 0 contracts;
2. redesigns the weak parts while preserving the non-negotiables:
   - Bank A signs; Bank B verifies via the trust registry
   - AES-256-GCM is confidentiality only
   - institution-scoped, non-transitive Identity Block connections
   - separate initial and transfer liveness
   - liveness is separate from holder match
   - ML emits signals only
   - scoring mathematics are deferred
   - PostgreSQL is authoritative
   - no premature blockchain;
3. makes the result implementation-ready and phase-aware (Phase 1A / 1B split).

## Decisions Recorded

| Decision | Choice |
|---|---|
| Treatment of the phase-gate conflict | 2026-09-15: draft package + proposed amendment. 2026-09-16: **accepted**; roadmap and tech stack amended |
| Package format | Multi-file markdown under `docs/phase-1/`, one file per ADR |
| Phase 1 scope (2026-09-16) | Build **everything as designed**: Gate 1A then Gate 1B, not the lean or demo-first variant |
| Bank signing-key custody in Phase 1 | Separate per-institution signing-agent process; dev keys from a mounted secrets path, never PostgreSQL |
| Liveness engine integration | Provider Contract v1 + engine change list; core uses a labelled stand-in and an HTTP adapter flagged `UNVALIDATED_MODEL` |

## Inputs

| Input | Location | Notes |
|---|---|---|
| Current baseline (BL) | `~/Downloads/uKYC_Phase1_Advanced_Core_Master_Architecture_FINAL.pdf` | Outside repo; 29 pp |
| Master Prompt | `~/Downloads/Claude_Code_Pro_Advanced_uKYC_Phase1_Master_Prompt.md` | Outside repo |
| Earlier baseline (EB) with reviewer notes A1/A2 | `~/Downloads/Reusable_KYC_Architecture_final2 (1).pdf` | Outside repo; 34 pp |
| Liveness engine (LE) | `~/Desktop/liveness/test 1/kyc-liveness-system/` (= `kyc-liveness-system (2).zip`) | Outside repo |
| Colab master notebook (NB) | `~/Desktop/liveness/test 1/kyc_liveness_colab_master.ipynb` | Outside repo; newest engine work |
| Phase 0 repo, roadmap, tech stack, cloud plan | This repository | Governing documents |

## Reading Order

1. [00 — Baseline critique](00-baseline-critique.md): what is wrong and why.
2. [01 — Overview, scope, principles](01-overview-scope-principles.md): the redesigned system at a glance, including the trust statement.
3. [16 — Phase boundaries and roadmap](16-phase-boundaries-and-roadmap.md): how this fits the phase-gate rule.
4. [04 — Credentials and transfer](04-credential-and-presentation.md) and [06 — Signatures and trust registry](06-signatures-trust-registry-keys.md): the core proposition.
5. [02 — Identity Blocks and reliance graph](02-identity-blocks-and-reliance-graph.md) and [08 — Consent, authorization, revocation](08-consent-authorization-revocation.md).
6. [10 — State machines](10-state-machines.md): the canonical vocabulary.
7. Remaining files as needed.

**Implementation records** (written as the phase was built, not as part of the original package):
sprint plans `sprint-1.1-plan.md` … `sprint-1.9-plan.md`, one per sprint, each with a note per batch
and a review against the design; [`gate-1a-record.md`](gate-1a-record.md) (**passed 2026-09-18**);
[`gate-1b-record.md`](gate-1b-record.md) (evidence complete 2026-10-02, awaiting acceptance);
[`backlog-1a.md`](backlog-1a.md).

## Section Map (Master Prompt Required Output)

| # | Required section | Location |
|---|---|---|
| — | Required architectural critique | [00-baseline-critique.md](00-baseline-critique.md) |
| 1 | Executive Summary | [01 §1](01-overview-scope-principles.md#1-executive-summary) |
| 2 | Phase 1 objective | [01 §2](01-overview-scope-principles.md#2-phase-1-objective) |
| 3 | Scope / non-goals | [01 §3](01-overview-scope-principles.md#3-scope-and-non-goals) |
| 4 | Design principles | [01 §4](01-overview-scope-principles.md#4-design-principles) |
| 5 | System context | [01 §5](01-overview-scope-principles.md#5-system-context) |
| 6 | Domain model | [01 §6](01-overview-scope-principles.md#6-domain-model) |
| 7 | Identity Block architecture | [02 §7](02-identity-blocks-and-reliance-graph.md#7-identity-block-architecture) |
| 8 | Identity Block graph | [02 §8](02-identity-blocks-and-reliance-graph.md#8-identity-block-graph) |
| 9 | Link semantics | [02 §9](02-identity-blocks-and-reliance-graph.md#9-link-semantics) |
| 10 | Link state machine | [02 §10](02-identity-blocks-and-reliance-graph.md#10-link-state-machine), full table [10 §30.11](10-state-machines.md#3011-reliance-link) |
| 11 | Verification architecture | [03 §11](03-verification-ovd-evidence.md#11-verification-architecture) |
| 12 | OVD architecture | [03 §12](03-verification-ovd-evidence.md#12-ovd-architecture) |
| 13 | Evidence architecture | [03 §13](03-verification-ovd-evidence.md#13-evidence-architecture) |
| 14 | Credential architecture | [04 §14](04-credential-and-presentation.md#14-credential-architecture) |
| 15 | Credential transfer architecture | [04 §15](04-credential-and-presentation.md#15-credential-transfer-architecture) |
| 16 | Initial liveness | [04 §16](04-credential-and-presentation.md#16-initial-liveness) |
| 17 | Transfer-time liveness | [04 §17](04-credential-and-presentation.md#17-transfer-time-liveness) |
| 18 | Holder matching | [04 §18](04-credential-and-presentation.md#18-holder-matching) |
| 19 | Liveness Engine integration | [05 §19](05-liveness-engine-integration.md#19-liveness-engine-integration) |
| 20 | Bank signature architecture | [06 §20](06-signatures-trust-registry-keys.md#20-bank-signature-architecture) |
| 21 | Public-key Trust Registry | [06 §21](06-signatures-trust-registry-keys.md#21-public-key-trust-registry) |
| 22 | AES encryption | [07 §22](07-encryption.md#22-aes-encryption) |
| 23 | Consent | [08 §23](08-consent-authorization-revocation.md#23-consent) |
| 24 | Authorization | [08 §24](08-consent-authorization-revocation.md#24-authorization) |
| 25 | Revocation | [08 §25](08-consent-authorization-revocation.md#25-revocation) |
| 26 | Key rotation | [06 §26](06-signatures-trust-registry-keys.md#26-key-rotation) |
| 27 | Scoring boundary | [09 §27](09-scoring-and-policy-boundaries.md#27-scoring-boundary) |
| 28 | Policy boundary | [09 §28](09-scoring-and-policy-boundaries.md#28-policy-boundary) |
| 29 | State-machine inventory | [10 §29](10-state-machines.md#29-state-machine-inventory) |
| 30 | Full transition tables | [10 §30](10-state-machines.md#30-full-transition-tables) |
| 31 | Event model | [11 §31](11-events-audit-data-model-cache.md#31-event-model) |
| 32 | Audit model | [11 §32](11-events-audit-data-model-cache.md#32-audit-model) |
| 33 | Database model | [11 §33](11-events-audit-data-model-cache.md#33-database-model) |
| 34 | API contract | [12 §34](12-api-contract.md#34-api-contract) |
| 35 | Cache / Valkey / Redis strategy | [11 §35](11-events-audit-data-model-cache.md#35-cache-valkey-and-redis-strategy) |
| 36 | Initial KYC sequence diagram | [13 §36](13-end-to-end-flows.md#36-initial-kyc-sequence-diagram) |
| 37 | Credential-transfer sequence diagram | [13 §37](13-end-to-end-flows.md#37-credential-transfer-sequence-diagram) |
| 38 | Graph traversal sequence | [13 §38](13-end-to-end-flows.md#38-graph-traversal-sequence) |
| — | Flow D key compromise · Flow E holder mismatch · Flow F false identity link | [13 Flow D](13-end-to-end-flows.md#flow-d-key-compromise) · [Flow E](13-end-to-end-flows.md#flow-e-holder-mismatch) · [Flow F](13-end-to-end-flows.md#flow-f-false-identity-link) |
| 39 | Failure / recovery | [13 §39](13-end-to-end-flows.md#39-failure-and-recovery) |
| 40 | Threat model | [14 §40](14-threat-and-privacy-model.md#40-threat-model) |
| 41 | Privacy model | [14 §41](14-threat-and-privacy-model.md#41-privacy-model) |
| 42 | Testing strategy | [15 §42](15-testing-strategy.md#42-testing-strategy) |
| 43 | Phase boundaries | [16 §43](16-phase-boundaries-and-roadmap.md#43-phase-boundaries) |
| 44 | Implementation roadmap | [16 §44](16-phase-boundaries-and-roadmap.md#44-implementation-roadmap) |
| 45 | ADRs | [§45 below](#45-adrs) |
| 46 | Risk register | [17 §46](17-risk-register-and-quality-assessment.md#46-risk-register) |
| 47 | Open decisions | [16 §47](16-phase-boundaries-and-roadmap.md#47-open-decisions) |
| 48 | Final architecture diagram | [01 §48](01-overview-scope-principles.md#48-final-architecture-diagram) |
| 49 | Architecture quality assessment | [17 §49](17-risk-register-and-quality-assessment.md#49-architecture-quality-assessment) |
| — | KYC change propagation and dependent-system synchronisation (added 2026-09-18, Phase 1B) | [18](18-kyc-change-propagation.md) |

## 45. ADRs

ADR-001 to ADR-025 have status **Accepted** (2026-09-16). ADR-026 is **Proposed** (2026-09-18).

**Required by the Master Prompt:**

| # | Required ADR | File |
|---|---|---|
| 1 | Advanced Phase 1 core rather than minimal walking skeleton | [ADR-001](adr/ADR-001-advanced-phase-1-core.md) |
| 2 | Separate lifecycle state machines | [ADR-002](adr/ADR-002-separate-lifecycle-state-machines.md) |
| 3 | Separate Identity Block and Credential | [ADR-003](adr/ADR-003-separate-identity-block-and-credential.md) |
| 4 | Identity Block graph rather than global customer record | [ADR-004](adr/ADR-004-identity-block-graph-not-global-record.md) |
| 5 | Non-transitive relationship semantics | [ADR-005](adr/ADR-005-non-transitive-relationships.md) |
| 6 | Separate initial and transfer liveness | [ADR-006](adr/ADR-006-separate-initial-and-transfer-liveness.md) |
| 7 | Separate liveness and holder match | [ADR-007](adr/ADR-007-separate-liveness-and-holder-match.md) |
| 8 | Bank A signs / Bank B verifies | [ADR-008](adr/ADR-008-bank-a-signs-bank-b-verifies.md) |
| 9 | Public-key trust registry | [ADR-009](adr/ADR-009-public-key-trust-registry.md) |
| 10 | AES-256-GCM confidentiality boundary | [ADR-010](adr/ADR-010-aes-256-gcm-confidentiality-boundary.md) |
| 11 | PostgreSQL authoritative state | [ADR-011](adr/ADR-011-postgresql-authoritative-state.md) |
| 12 | Valkey default / Redis-compatible abstraction | [ADR-012](adr/ADR-012-valkey-default-redis-compatible-abstraction.md) |
| 13 | ML engine separated from KYC policy | [ADR-013](adr/ADR-013-ml-engine-separated-from-kyc-policy.md) |
| 14 | Scoring engine deferred design | [ADR-014](adr/ADR-014-scoring-engine-deferred-design.md) |
| 15 | Immutable historical credentials | [ADR-015](adr/ADR-015-immutable-historical-credentials.md) |
| 16 | No implicit global score | [ADR-016](adr/ADR-016-no-implicit-global-score.md) |
| 17 | No premature blockchain | [ADR-017](adr/ADR-017-no-premature-blockchain.md) |

**Additional ADRs from this review:**

| ADR | Decision |
|---|---|
| [ADR-018](adr/ADR-018-institution-signing-agent-custody.md) | Institution signing-agent custody |
| [ADR-019](adr/ADR-019-issuance-receipts-and-signed-status-lists.md) | Issuance transparency receipts and issuer-signed status lists |
| [ADR-020](adr/ADR-020-single-capture-holder-verification.md) | Single-capture holder verification bound to consent |
| [ADR-021](adr/ADR-021-relier-owned-presentation-derived-links.md) | Relier-owned, presentation-derived reliance links |
| [ADR-022](adr/ADR-022-portable-credential-vs-issuer-record.md) | PortableCredential separate from IssuerCredentialRecord |
| [ADR-023](adr/ADR-023-per-claim-salted-commitments.md) | Per-claim salted commitments and keyed audit hashes |
| [ADR-024](adr/ADR-024-liveness-provider-contract-v1.md) | Liveness Provider Contract v1 |
| [ADR-025](adr/ADR-025-static-fsm-tables-and-transactional-audit.md) | Static FSM tables with transactional events, audit and outbox |
| [ADR-026](adr/ADR-026-kyc-change-propagation.md) | KYC change propagation: issuer-owned change, platform-routed, consent-bound delivery (**Proposed**, 2026-09-18; Phase 1B) |

## Headline Results

- **Critique:** 8 CRITICAL, 14 HIGH, 10 MEDIUM, 5 LOW findings ([00](00-baseline-critique.md)).
- **Scores:** baseline **4.4/10 (44/100)** → proposed **6.9/10 (69/100)**, capped as design-only ([17 §49](17-risk-register-and-quality-assessment.md#49-architecture-quality-assessment)).
- **Phase plan:** Gate 1A (roadmap's original Phase 1 intent), then Gate 1B (reusable credential core in one deployment) ([16 §44](16-phase-boundaries-and-roadmap.md#44-implementation-roadmap)).
- **Blockers for any real-world use:**
  - no validated liveness or injection-attack detection
  - non-commercial face-model weights
  - platform-operator trust in a single deployment
  - legal review pending ([17 §46](17-risk-register-and-quality-assessment.md#46-risk-register)).

## What Is Not Changed by This Package

`docs/identity-gateway-roadmap.md`, `docs/identity-gateway-tech-stack.md`,
`docs/cloud-development-production-plan.md`, `packages/shared-schemas/openapi/ukyc.yaml`, all code,
migrations, CI and Compose files. Proposed changes to those are listed in
[16 Roadmap Reconciliation](16-phase-boundaries-and-roadmap.md#roadmap-reconciliation),
[12 §34.6](12-api-contract.md#346-phase-0-contract-corrections) and [11 §33.5](11-events-audit-data-model-cache.md#335-phase-0-infrastructure-alignment-p10).
