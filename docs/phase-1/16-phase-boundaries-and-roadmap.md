# uKYC Phase 1 — Phase Boundaries, Roadmap and Open Decisions

> **Status:** Accepted 2026-09-16 — implementation baseline. [ADR-001](adr/ADR-001-advanced-phase-1-core.md) was accepted on 2026-09-16 and
> `docs/identity-gateway-roadmap.md` plus `docs/identity-gateway-tech-stack.md` have been amended to match.

## 43. Phase Boundaries

### 43.1 Why the Phase Must Split

The baseline expands Phase 1 into the whole reusable-KYC core. The committed roadmap places real crypto
in Phase 2, real ML in Phase 3, and consent plus cross-institution reuse in Phase 5
([00 H8](00-baseline-critique.md#b-high-findings)). The project rule requires strict phase order and a
full gate per phase (`CLAUDE.md`). A single advanced Phase 1 for one developer has no reachable gate and
blurs the rule.

**Proposal:** split Phase 1 into two sub-phases, each with a full Phase Gate.

- **1A** preserves the roadmap's original Phase 1 intent.
- **1B** delivers the product's central proposition within a single deployment.

Later phases become hardening and scale-out of seams that 1A and 1B define, not rewrites.

### 43.2 Boundary Table

| Phase | Primary responsibility | Consumes from earlier phases | Leaves as seams for later |
|---|---|---|---|
| **0** Foundations | Repo, Go service, PostgreSQL, Valkey, OpenAPI pipeline, CI, logging boundary | — | Schemas v0, `SECRETS_PATH`, logging wrapper |
| **1A** Core onboarding skeleton | FSM kernel, audit chain, crypto library, verification (sessions, checks, evidence, OVD, raw material), stand-ins, gates + `score-stub-v0` + policy v1, Identity Block + versions + holder biometric reference, tenant auth, idempotency | Phase 0 | `ScoringEngine`, `KeyProvider`, `LivenessProvider` / `FaceMatcher`, `SourceDocumentVerifier`, check plan config |
| **1B** Reusable credential core | Institution lifecycle, trust registry + checkpoints + receipts, signing agents, issuance, PortableCredential, status lists, isolated verifier, holder channel, transfer consent + authorization, single-capture holder verification, delivery (pull), reuse onboarding, reliance links + router, liveness adapter + conformance | 1A | `SnapshotProvider`, signing-agent API, HPKE delivery contract, `DEVICE_KEY` binding method, match-derived link types (reserved), notice push |
| **2** Core hardening | OpenBao custody (KEKs, agent keys), HSM path, HPKE push delivery, WebAuthn holder device-key binding and holder-signed consent, webhooks, step-up, observability, RLS, rotation-delay enforcement, `gosec` / `govulncheck`, threat model v1 mapped to code | 1B seams | — |
| **3** AI/ML platform | Validated liveness/PAD, injection detection, document AI, calibrated matching, model registry, replacement of non-commercial weights, `score-v1+` feature design (if scoring is designed then) | Provider Contract v1, evidence provenance | — |
| **4** Mock ecosystem | Adversarial scenario injection for all provider contracts, SoftHSM mock bank HSM, customer document uploads (`ovd-uploads`) and the institution OSV review path (`osv-review`) — *moved from Phase 1A by product-owner decision, 2026-09-17* | Contracts, stand-in shapes | — |
| **5** Trust mesh | Institution-operated nodes/agents, consortium governance quorum, pairwise identifiers, match-derived links, unlinkable presentation, risk-signal propagation, ledger decision | Registry, receipts, reliance links, notices | — |
| **6** Production ops | Kubernetes, KMS/HSM, measured performance, DR, legal and compliance review | All | — |

### 43.3 Seam → Later Implementation

| Seam defined in Phase 1 | Later implementation | Changes required to domain model |
|---|---|---|
| `KeyProvider` (local keyring) | OpenBao Transit (2), KMS/HSM (6) | None |
| Signing-agent API (context-restricted) | OpenBao/HSM-backed agent (2), institution-operated agent (5) | None |
| `holder_binding.method` enum | `DEVICE_KEY` (2) | Additive enum value |
| Presentation receipt (platform-signed) | Holder device-key signature (2) | Additive field |
| Delivery (pull materialisation) | HPKE push (2) | New delivery mode |
| `LivenessProvider` / `FaceMatcher` + `provider_class` | Validated models (3) | None |
| Stand-in providers | Adversarial mocks (4) | None |
| `ScoringEngine` + `score-stub-v0` | Designed scoring engine | New `model_version` |
| Registry + checkpoints | External witnessing / ledger evaluation (5) | None |
| Reserved link states `PROPOSED`, `MATCH_EVIDENCE_PENDING` | Match-derived links (5) | Additive states and type |
| Notices (pull) | Webhooks (2), cross-node routing (5) | None |

## 44. Implementation Roadmap

Sizes are relative (S < M < L < XL) for one developer; no dates are asserted. Epics map to the baseline
build order (BL §31, P1.1–P1.20).

```mermaid
flowchart LR
  P10[P1.0 Gate + contract prep] --> P11[P1.1 Kernel]
  P11 --> P12[P1.2 Crypto library]
  P11 --> P13[P1.3 Verification + stand-ins]
  P12 --> P13
  P13 --> P14[P1.4 Gates, scoring stub, policy]
  P14 --> P15[P1.5 Identity Block + reference]
  P15 --> G1A{{Gate 1A}}
  G1A --> P16[P1.6 Trust registry + agents]
  P16 --> P17[P1.7 Issuance + status lists]
  P16 --> P18[P1.8 Verifier module]
  P17 --> P18
  G1A --> P19[P1.9 Holder channel, consent, authorization]
  P18 --> P110[P1.10 Transfer + holder verification + delivery]
  P19 --> P110
  P110 --> P111[P1.11 Reuse onboarding + reliance links]
  P13 -.-> P112[P1.12 Liveness contract adapter + conformance]
  P112 --> P110
  P111 --> P114[P1.14 KYC change propagation]
  P17 --> P114
  P114 --> P113
  P111 --> P113[P1.13 Failure suite, E2E, review]
  P113 --> G1B{{Gate 1B}}
```

| Epic | Scope | Depends on | Key deliverables | Exit checks | Size | Baseline map |
|---|---|---|---|---|---|---|
| **P1.0** Gate and contract preparation | Phase 0 gate passed; ADR-001 accepted and roadmap/tech-stack amended; OpenAPI corrections CR1–CR8 applied with handler stubs; Compose/CI images aligned (PostgreSQL 18, Valkey 9); DB roles; `depguard` rules; PII-lint script; Phase 1A backlog and sprint plan in `docs/phase-1/` | Phase 0 | Amended roadmap, spec v1 skeleton, backlog | CI green; G-01 | M | — |
| **P1.1** Kernel | Typed ids; shared schemas v1; FSM engine (static tables, guards, optimistic concurrency, command dedupe); domain events; audit chain + checkpoints; outbox + workers; sweeper framework; Idempotency-Key store; tenant API keys; authz table; error model | P1.0 | `kernel/*`, migrations 1A-001… | T-SM-01…08, T-AU-01…04, T-API-03/04 | L | P1.1, P1.2, P1.16 |
| **P1.2** Crypto library | Strict JSON + JCS; Ed25519; AES-256-GCM envelope + STREAM; `KeyProvider` local keyring; salted commitments; HMAC utilities; `trustctl keyring init` | P1.1 | `crypto/*`, golden vectors | T-SIG-01, T-SIG-08, T-EN-01…07, T-EN-10…12 | M | P1.10 |
| **P1.3** Verification and stand-ins | Sessions (`ONBOARDING_FULL`); checks; evidence; OVD record; raw material; `SourceDocumentVerifier`; DigiLocker-like, UIDAI-like, liveness/match stand-ins with fixtures; initial-KYC capture challenges; onboarding consents | P1.1, P1.2 | `domain/verification`, `domain/ovd`, `providers/standin/*` | T-FX-01, T-FR-01…05, T-FR-11/12, T-LV-01/02/04 | L | P1.3, P1.4, P1.5 |
| **P1.4** Gates, scoring stub, policy | Gate catalogue; `ScoringEngine` + `score-stub-v0`; policy v1 config + schema; decisions; manual review | P1.3 | `domain/scoring`, `domain/policy` | T-SC-01…07, T-PO-01…04 | M | P1.15 |
| **P1.5** Identity Block and reference | Blocks + versions; lookup index; CDD refresh; holder biometric reference enrollment; cascades; E2E-01 without issuance | P1.4 | `domain/identityblock`, `domain/biometricref` | T-SM-09, T-PR-02/03, E2E-01 (1A variant) | M | P1.6, P1.17 (part) |
| **Gate 1A** | Full phase-gate checklist ([§44.1](#441-gate-checklists)) | P1.0–P1.5 | Sprint review, retro, phase review | Explicit acceptance | — | — |
| **P1.6** Trust registry and agents | Institution lifecycle; registry proposals / entries / checkpoints; root certification via `trustctl`; trust-signer mode; signing-agent binary (context/schema restriction, signing log); key registration, rotation, revocation, compromise | Gate 1A | `domain/trust`, `services/signing-agent`, `tools/trustctl` | T-SIG-09, T-SIG-13…15, T-SM (registry FSMs) | XL | P1.7, P1.9 |
| **P1.7** Issuance and status | Issuance jobs; PortableCredential assembly; receipts; credential status events; status-list allocation and publisher | P1.6 | `domain/credential` | T-SM-11, T-TR-25, T-FR-08…10 | L | P1.8 |
| **P1.8** Verifier module | Isolated verifier; snapshot provider with rollback detection; status evaluation; negative vector suite | P1.6, P1.7 | `verifier/` | T-SIG-02…12, T-SIG-16 | M | P1.9 |
| **P1.9** Holder channel, consent, authorization | Request and share codes; holder sessions; consent artefacts and catalogue; authorization records; minimal dev holder page; security headers | Gate 1A | `holderchannel/`, `domain/consent`, `domain/authorization` | T-CN-01…06, T-AZ-03 | L | P1.13 |
| **P1.10** Transfer, holder verification, delivery | Transfer FSM; single-capture holder verification; presentation receipts; delivery materialisation; RP projection; throttles | P1.8, P1.9, P1.12 | `domain/transfer`, `domain/delivery` | T-TR-01…24, T-AZ-04, T-CA-01…04 | XL | P1.12, P1.18 |
| **P1.11** Reuse onboarding and graph | `ONBOARDING_REUSE` + intake; reliance links + basis + trigger; router; notices; `LINK_ONLY`; holder link challenge | P1.10 | `domain/reliance` | T-GR-01…09, E2E-02 | L | P1.14 |
| **P1.12** Liveness contract adapter | Provider Contract v1 spec files; HTTP adapter (`UNVALIDATED_MODEL`); conformance suite; engine change list tracked in the engine repo; template extraction and **orchestrated holder biometric enrollment** (moved from P1.5 by product-owner decision, 2026-09-17) | P1.3 (parallel) | `providers/livenesshttp`, `openapi/internal/liveness-provider-v1.yaml` | T-LV-03, T-LV-05…09 | M | P1.11 |
| **P1.14** KYC change propagation *(added 2026-09-18)* | KYC Change, Change Propagation and Change Notification state machines; `lineage_seq` in PortableCredential; eligibility; minimal notices; `UPDATE_DELIVERY` consent and retrieval; acknowledgements and dependent state; stale report; duplicate routing to the change flow ([18](18-kyc-change-propagation.md)) | P1.7, P1.8, P1.11 | `domain/kycchange`, `domain/propagation` | T-KC-01…17 | L | — |
| **P1.13** Failure suite, E2E, review | Remaining T-FR; E2E-03…07; threat-model walk-through against implemented controls; docs updated to as-built; Phase Gate 1B review | P1.11 | Updated `docs/phase-1/*`, gate record | All suites green; G-02 | M | P1.19, P1.20 |
| **Gate 1B** | Full phase-gate checklist | P1.6–P1.14 | Sprint review, retro, phase review | Explicit acceptance | — | — |

### 44.1 Gate Checklists

**Gate 1A** (maps to the roadmap's Phase 1 exit criterion, amended per ADR-001):

- [ ] G-01: ADR-001 accepted; roadmap and tech-stack amendments merged.
- [ ] Session → stand-in evidence → gates → `score-stub-v0` → policy → decision → Identity Block `ACTIVE`, reproducibly (determinism test), with reason codes and versions.
- [ ] Every legal/illegal transition test generated and green for 1A FSMs.
- [ ] Audit chain verifies; checkpoints issued; no PII in events, audit or logs (PII lint + log scan).
- [ ] AES envelope in use for all P2/P3 data; no plaintext PII columns; no key material in DB or repo.
- [ ] Idempotency, concurrency and failure-path tests (T-FR-01…05, 11, 12) green.
- [ ] Security review: authz matrix tests, BOLA suite, forbidden-endpoint check.
- [ ] Documentation updated to as-built; known issues recorded.
- [ ] Explicit acceptance by the product owner.

**Gate 1B:**

- [ ] Bank A signing agent issues a receipted PortableCredential; no credential exists unsigned or unreceipted.
- [ ] Bank B's verifier (isolated module, DB role) verifies it from bytes + snapshot + status list; all negative vectors fail correctly.
- [ ] Planned rotation keeps historical credentials `VALID`; compromise window classifies `SUSPECT` by `log_seq`.
- [ ] Transfer: every terminal reachable and tested; no biometrics before validation; single capture; consent granted only with holder verification; re-checks at authorization and release.
- [ ] RP projection leaks no status before holder verification; issuer tenant learns no relier identity.
- [ ] Reliance link created only from reuse onboarding; non-transitivity test green; notices routed.
- [ ] Liveness adapter passes conformance against the stand-in; engine results always `UNVALIDATED_MODEL` and blocked outside dev/test.
- [ ] G-02: licence blocker for InsightFace weights recorded; no real biometric data processed.
- [ ] E2E-01…07 green; failure matrix F1–F40 covered.
- [ ] Threat model walk-through: each TH row marked implemented / partial / deferred with phase.
- [ ] Documentation updated; explicit acceptance.

### 44.2 Cut or Deferred from Phase 1 (to keep it practical)

| Item | Phase 1 treatment | Implemented in |
|---|---|---|
| HPKE push delivery | Contract paragraph only | 2 |
| W3C VC / Data Integrity compatibility claims | Not claimed | Evaluate 5 |
| Rotation-delay enforcement, governance quorum | Fields modelled | 2 / 5 |
| Link challenge sub-states | `SUSPENDED(reason=CHALLENGED)` | — |
| Delivery retry / push states | Pull materialisation only | 2 |
| Retention scheduler | Manual purge command | 2 |
| Epoch-KEK crypto-shredding | Documented; per-DEK destroy only | 2 |
| Reviewer UI | API-only review | 2+ |
| PostgreSQL Row-Level Security | Tenant-scoped queries + tests | 2 |
| Real liveness engine in the loop | Adapter behind flag, `UNVALIDATED_MODEL`, dev/test only | 3 |
| Batch issuance / unlinkable presentation | Accepted linkability | 5 |
| WebAuthn device-key binding, holder-signed consent | Enum and fields reserved | 2 |
| Webhooks | Pull notices | 2 |
| OpenTelemetry | Structured logs only | 2 |

## Roadmap Reconciliation

Committed roadmap items versus the proposal. **Change types:** *Unchanged*; *Narrowed* (less than
committed); *Split* (minimal part earlier, rest unchanged); *Earlier* (moved earlier with justification
under the rule "if a genuine dependency requires a minimal interface early, build only that minimum").

| Roadmap item | Committed phase | Proposed | Change | Justification |
|---|---|---|---|---|
| Session state machine with transition table and audit | 1 | 1A | Unchanged (extended with reuse type and terminal states) | — |
| Tenant API keys, Idempotency-Key, structured errors | 1 | 1A | Unchanged | — |
| Provider interfaces + labelled stand-ins | 1 | 1A | Unchanged (shaped as DigiLocker-like / UIDAI-like per A2) | — |
| Scoring Engine v1 (layered, weights, `score-v1`) | 1 | Contract + `score-stub-v0` in 1A; algorithm when scoring is designed | **Narrowed** | Product owner decision ([ADR-014](adr/ADR-014-scoring-engine-deferred-design.md)); ScoreResult shape and determinism test kept |
| Policy Engine v1 | 1 | 1A | Unchanged | — |
| Postgres data model | 1 | 1A/1B | Extended | — |
| Document encryption: AEAD | 2 | AES-256-GCM envelope at rest in 1A | **Split / Earlier (minimal)** | Phase 1 persists real claim fields and biometric templates; storing them unencrypted would contradict the Phase 0 non-functional requirement to never expose PII. `KeyProvider` keeps OpenBao in Phase 2. |
| Document delivery: HPKE key wrapping | 2 | 2 | Unchanged | Phase 1 delivery is in-platform |
| Real cryptographic signing | 2 (per earlier baseline) | 1B | **Earlier** | Bank A signs / Bank B verifies is the product's central proposition (Master Prompt non-negotiable); custody hardening (OpenBao/HSM) remains Phase 2 |
| Webhook security | 2 | 2 | Unchanged | Pull notices in 1B |
| WebAuthn / step-up | 2 | 2 | Unchanged | `DEVICE_KEY` reserved |
| Policy v2 conflict precedence | 2 | 2 | Unchanged | — |
| Secrets via OpenBao | 2 | 2 (local keyring in 1A) | Unchanged | Uses `SECRETS_PATH` placeholder |
| OpenTelemetry | 2 | 2 | Unchanged | — |
| Rate limiting | 2 | Minimal limits on codes, captures, share codes in 1B | **Earlier (minimal)** | Single-use codes and biometric attempts are brute-forceable without limits |
| Threat model v1 mapped to code | 2 | Design model in this package; code mapping in Gate 1B review and Phase 2 | Split | — |
| Property-based tests for scoring | 2 | Contract properties in 1A | Split | — |
| ML inference gateway, validated liveness, document AI, matching, model registry | 3 | 3 | Unchanged | 1B adds only the contract, adapter and provenance fields (minimal interface) |
| Adversarial mock ecosystem | 4 | 4 | Unchanged | Stand-ins are deterministic fixtures, not scenario injection |
| Pairwise identifiers, blind indexing | 5 | 5 | Unchanged | Institution-scoped index only |
| Consent engine | 5 | One-time transfer consent in 1B; standing consents and consent depth in 5 | **Earlier (narrow)** | Transfer cannot be authorised without it |
| Cross-institution reuse flow | 5 | 1B within one deployment (simulated institutions) | **Earlier** | Central proposition; Phase 5 keeps multi-node mesh, governance and privacy-preserving matching |
| Visibility matrix enforced as authorization | 5 | 1B for transfer and link scope | **Earlier (narrow)** | Needed to make reuse safe |
| Risk-signal propagation | 5 | 5 (1B routes only issuer status notices) | Unchanged | — |
| Ledger decision | 5 | 5 | Unchanged | 1B registry hash chain is not a ledger decision ([ADR-017](adr/ADR-017-no-premature-blockchain.md)) |
| FROST, BBS+/ZK | 5 | 5 | Unchanged | — |
| Kubernetes, DR, load testing, legal review | 6 | 6 | Unchanged | — |

**Proposed exit criteria text** (to replace roadmap §3 exit criteria on acceptance):

> **Phase 1A exit:** a single institution can create a session, push it through the pipeline with
> labelled stand-in evidence, apply hard gates, `score-stub-v0` and a versioned policy, and obtain a
> reproducible, auditable decision with reason codes and an activated, encrypted, versioned Identity
> Block. No real ML, no blockchain.
>
> **Phase 1B exit:** within one deployment hosting multiple simulated institutions, Bank A's signing agent
> issues a receipted credential. Bank B verifies it through the trust registry and status list after
> holder consent and single-capture holder verification, receives consented claims, completes its own
> onboarding, and holds a relier-owned reliance link. Every failure path terminates explicitly and audibly.

## 47. Open Decisions

| # | Decision | Owner | Needed by | Assumption used in this package |
|---|---|---|---|---|
| OD-1 | Accept ADR-001 (Phase 1A/1B split and roadmap amendment) | Product owner | Before P1.0 | Proposed as written |
| OD-2 | PortableCredential excludes score, tier and decision | Product owner | P1.7 | Excluded ([ADR-022](adr/ADR-022-portable-credential-vs-issuer-record.md)) |
| OD-3 | Consent artefact: align with an external standard (e.g. Account Aggregator artefact) or keep a custom inspired model | Product owner + legal | P1.9 | Custom, AA-inspired |
| OD-4 | Retention periods (raw documents, claims, audit, rejected sessions) | Legal | Defaults at P1.3; final Phase 6 | Configurable placeholders |
| OD-5 | Acceptability of issuer-held face templates for cross-institution holder binding | Legal + product | P1.10 (for real use: Phase 6) | `ISSUER_ENROLLED_FACE_1TO1` with explicit consent |
| OD-6 | Assurance level definitions (`AL1`, `AL2`, reserved `AL3`) | Product + compliance | P1.7 | As in [04 §14.2](04-credential-and-presentation.md#142-portablecredential-v1) |
| OD-7 | Who operates trust governance in Phase 1–4, and the consortium model for Phase 5 | Product owner | P1.6 | Platform-operated governance role, logged and co-signed |
| OD-8 | Purpose code catalogue and consent text catalogue | Product + legal | P1.9 | Four purpose codes |
| OD-9 | Whether the issuer may be notified of reliance with holder opt-in | Product owner | Phase 5 | Issuer blind by default |
| OD-10 | Unlinkable presentation approach (per-RP batch issuance vs BBS+) | Architecture | Phase 5 | Linkability accepted |
| OD-11 | Match-derived links for pre-existing customers | Product + legal | Phase 5 | `LINK_ONLY` presentation instead |
| OD-12 | Replacement model weights (commercially licensed) | ML | Phase 3 | InsightFace weights blocked for real use |
| OD-13 | Holder channel ownership (platform-hosted vs institution SDK) and share-code source (issuer channel vs holder wallet) | Product | Phase 2 | Platform-hosted page; issuer-channel share codes |
| OD-14 | Default TTLs and caps (transfer 30 min, 3 attempts, 5 failures / 24 h, status age 15 min, snapshot age 10 min) | Product + security | P1.10 | As stated |
| OD-15 | Whether relying parties may accept `SUSPECT` credentials under manual review | Product + security | Phase 2 | Not allowed in Phase 1 |
| OD-16 | Tenant ↔ institution cardinality beyond 1:1 | Architecture | Phase 5 | 1:1 |
| OD-17 | Institution-held issuance approval (protects against a compromised core requesting signatures) | Security | Phase 2 | Detective control (signing-log reconciliation) only |
| OD-18 | A returning customer whose earlier block is closed, revoked or archived: the lookup index is kept until purge, so the person cannot be onboarded again within retention | Product + legal | P1.14 | Manual review (`DUPLICATE_PRIOR_RELATIONSHIP_ENDED`); the reviewer can only reject |
| OD-19 | Whether holders are offered a standing `UPDATE_DELIVERY` consent at transfer, and its maximum duration | Product + legal | P1.14 | Offered, off by default, at most the reliance validity |
| OD-20 | Acknowledgement window for change notifications, and the relier escalation when it lapses | Product | P1.14 | 7 days; stale report |
| OD-21 | Whether a material claim change revokes the predecessor credential or only supersedes it | Product + compliance | P1.14 | Revoke (`MATERIAL_CHANGE`), as [04 §14.5](04-credential-and-presentation.md#145-immutability-and-re-issuance) |
| OD-22 | Whether an institution may route a suspected-change duplicate onboarding to the change flow without a reviewer | Product + security | P1.14 | Not allowed: reviewer confirms |

**Baseline open questions (BL §33) — status after this package.**

| Baseline question | Status |
|---|---|
| What evidence is required to create a link? | Answered ([02 §9.4 Q2](02-identity-blocks-and-reliance-graph.md#94-answers-to-the-sixteen-hard-questions)) |
| Who may propose and approve a link? | Answered (Q3, Q4) |
| What relationship types exist? | Answered (Q6) |
| What can a requester discover before vs after consent? | Answered: nothing about the holder or issuer before holder engagement and verification ([04 §15.6](04-credential-and-presentation.md#156-relying-party-projection-no-status-oracle)) |
| How is anti-enumeration implemented? | Answered ([02 Graph Privacy Controls](02-identity-blocks-and-reliance-graph.md#graph-privacy-controls), T-GR-04) |
| Identifier / matching strategy for subject correlation? | Institution-scoped only; matching deferred (OD-11) |
| Can an institution challenge another institution's link? | Answered: the issuer acts on its own credential/block; the relier and holder challenge links (Q9) |
| Conflicting identity attributes? | Answered (Q14) |
| Governance authority for the trust registry? | Open (OD-7); interim answer in [06 §21.6](06-signatures-trust-registry-keys.md#216-governance) |
| Emergency process for a compromised bank signing key? | Answered ([06 Key Compromise Procedure](06-signatures-trust-registry-keys.md#key-compromise-procedure)) |
