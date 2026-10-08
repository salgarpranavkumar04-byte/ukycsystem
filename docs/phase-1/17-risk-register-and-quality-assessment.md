# uKYC Phase 1 — Risk Register and Architecture Quality Assessment

> **Status:** Accepted 2026-09-16 — implementation baseline. See [README](README.md).

## 46. Risk Register

Likelihood (L) and impact (I): **H**igh / **M**edium / **L**ow. Rating = worst of the pair when either is H, else M.
Status: **Open** · **Mitigated-by-design** (design control exists, not yet implemented) · **Accepted** (documented residual) · **Closed** (control built, with the phase that built it).

| ID | Risk | Category | L | I | Rating | Mitigation | Early indicator | Owner | Status | Phase |
|---|---|---|---|---|---|---|---|---|---|---|
| R-01 | Phase 1 scope too large for one developer; no gate reached | Delivery | H | H | **H** | 1A/1B split with separate gates; cut list ([16 §44.2](16-phase-boundaries-and-roadmap.md#442-cut-or-deferred-from-phase-1-to-keep-it-practical)); relative sizing; P1.12 parallel | P1.1–P1.3 exceed plan by >50% | Product owner | Mitigated-by-design | 1A |
| R-02 | Roadmap amendment (ADR-001) not accepted; package must be re-cut | Governance | M | M | M | Reconciliation table isolates what moves; 1A equals original Phase 1 intent | Review feedback | Product owner | Open | P1.0 |
| R-03 | Phase 0 gate not yet passed; infra version drift (PostgreSQL 17 vs 18, Valkey 8 vs 9) | Governance / infra | H | M | **H** | P1.0 aligns images; Phase 1 stays locked until the gate passes | CI status on the Phase 0 PR | Product owner | Open | 0 / P1.0 |
| R-04 | Liveness engine does not reach validated PAD and injection resistance | Technology | H | H | **H** | Provider Contract v1; `provider_class` gates block real use; Phase 3 validation | Conformance failures; EER on real datasets | ML | Open | 3 |
| R-05 | InsightFace pretrained weights are non-commercial | Legal / supply chain | H | H | **H** | Recorded blocker (E18); weights digest on evidence; replacement in Phase 3 | Any pilot request | ML + legal | Open | 3 |
| R-06 | Cross-institution reuse of issuer-held face templates found impermissible | Legal | M | H | **H** | `holder_binding.method` enum; `DEVICE_KEY` (Phase 2); re-enrollment alternative documented | Legal review outcome (OD-5) | Legal | Open | 6 (earlier review advised) |
| R-07 | Retention obligations conflict with withdrawal and purge semantics | Legal | M | M | M | `RETAINED`, `LEGAL_HOLD`, `RETENTION_ONLY` states; configurable periods; custody transfer to relier | Legal review (OD-4) | Legal | Open | 6 |
| R-08 | Single-deployment platform insider can read data, run matcher, mint via agent host | Security / trust | M | H | **H** | Honest trust statement; agent separation; receipts and reconciliation; acknowledged checkpoints; OpenBao (2), bank-operated agents (5) | Bank due-diligence questions | Architecture | Accepted (Phase 1) | 2, 5 |
| R-TR1 | Governance bootstrap: a rogue institution or admin key is registered at onboarding | Trust governance | L | H | **H** | Out-of-band verification; logged entries; institution monitoring; quorum (5) | Unexpected `INSTITUTION_REGISTERED` | Governance | Mitigated-by-design | 1B, 5 |
| R-09 | Canonicalisation or crypto implementation defects (JCS edge cases, AAD misuse) | Security | M | H | **H** | Vetted stdlib primitives; strict JSON profile; RFC vectors; negative suites; external crypto review before Phase 2 | Vector failures; fuzzing crashes | Security | Mitigated-by-design | 1A |
| R-10 | Dev keyring or dev keys mistaken for production custody | Security | M | H | **H** | `environment` in keys and credentials; `LocalKeyringProvider` refuses `ENV=prod`; verifiers reject env mismatch | Deployment reviews | Security | Mitigated-by-design | 1A |
| R-11 | FSM kernel concurrency defects (deadlocks, lost updates, audit chain contention) | Engineering | M | M | M | Optimistic versions; sorted lock order; property tests; chain head per tenant | Conflict/deadlock metrics in tests | Engineering | Mitigated-by-design | 1A |
| R-12 | Credential linkability across colluding relying parties | Privacy | M | M | M | Consent-gated delivery; `presentation_id`; Phase 5 unlinkability evaluation (OD-10) | Multi-RP deployments | Architecture | Accepted | 5 |
| R-13 | Status-list or snapshot freshness causes high `INCONCLUSIVE` rates | Availability | M | M | M | Heartbeat publication; tunable bounds; monitoring | `INCONCLUSIVE` share > 2% in E2E soak | Engineering | Mitigated-by-design | 1B |
| R-14 | Stand-ins diverge from real provider behaviour, hiding integration issues | Quality | M | M | M | Contract-shaped stand-ins; conformance suite; Phase 4 adversarial mocks | Adapter surprises in Phase 3 | Engineering | Open | 3–4 |
| R-15 | Reliance graph seen as too limited (no linkage without presentation) | Product | M | M | M | `LINK_ONLY` transfers; Phase 5 match-derived links (OD-11) | Product feedback | Product owner | Accepted | 5 |
| R-16 | Holder friction (two codes, consent, capture) reduces completion | Product / UX | M | M | M | Platform-hosted flow; Phase 2 UX and holder wallet (OD-13) | Completion rate in pilots | Product | Open | 2 |
| R-17 | Engine evolves in Colab outside the monorepo; contract drift | Engineering | H | M | **H** | Change list E1–E22; conformance suite in engine CI; versioned contract file | Conformance failures | ML + engineering | Open | 1B–3 |
| R-18 | Crypto-shredding incomplete while backups or WAL hold wrapped DEKs | Privacy | M | M | M | Backup retention < purge SLA; epoch KEKs (Phase 2). **Closed 2026-10-08 (Phase 2, P2.9).** Each KEK version is an epoch: live DEKs rewrapped forward, a drained version destroyed once the backup window has passed (`custody.Epochs`, `kek_epochs`); a destroyed DEK is unrecoverable from any copy within epoch length + backup window | Backup policy review | Operations | Closed (Phase 2) | 2 |
| R-19 | Performance of envelope encryption, audit chaining and re-checks unmeasured | Performance | M | M | M | Phase 6 load tests; per-tenant chain heads; batching sweepers | E2E latency trends | Engineering | Open | 6 |
| R-20 | Relying party misuses delivered data beyond purpose | Legal / trust | M | H | **H** | Consent scope, purpose in receipt and audit; contractual controls (outside engineering) | Complaints / audits | Legal | Accepted (non-technical) | 6 |
| R-21 | Signing-oracle abuse by a compromised core is only detected, not prevented | Security | L | H | **H** | Context/schema restriction; rate limits; reconciliation; institution-held approval (Phase 2, OD-17). **Closed (Phase 2, P2.9 part 1).** Institution-held approval: the agent signs only under an approval it can verify and cannot mint, inside a window and a budget; the signing log names the approval | Reconciliation mismatch | Security | Closed (Phase 2) | 2 |
| R-22 | Personal data used in notebooks (real selfies, Drive-persisted crops) | Privacy | H | M | **H** | Engine change E20; synthetic or licensed datasets only | Files in engine repo or Drive | ML | Open | Now (engine repo) |
| R-23 | **Minimal disclosure is unverified end to end.** Every Phase 1B credential carries exactly one disclosable claim, because `sessionClaims` builds a block from `ovd.Claims` — document type, subject token, number, dates — which has no name or date of birth. The selective-disclosure machinery (per-claim salted commitments, per-claim assurance, the requested-claims intersection) is built and unit-tested, but no end-to-end run has ever had a claim to withhold, so §37's minimality and the Gate 1B disclosure claim rest on unit tests alone. | Privacy / evidence | M | M | M | E2E-02's assertion D fails the moment a credential carries more than one claim, so the gap cannot persist unnoticed; the fix is to let the signed-document stand-in carry a name and a date of birth (`identityblock.Claims`, `assemble.go` and the relier's consent text already handle both) and then ask for a strict subset. **Closed 2026-10-08 on unit-test evidence (OD-26, pending product-owner confirmation).** `DisclosableClaims` and `SelectDisclosed` are tested on a four-claim credential with a strict-subset request (`transfer/minimal_disclosure_test.go`); an end-to-end run with a multi-claim stand-in remains available in Phase 4 | E2E-02 assertion D failing with a longer claim list | Engineering | Closed (Phase 2, OD-26) | 1B or 4 |
| R-24 | **Flow F's third trigger does not exist.** Evidence can be `INVALIDATED` as a state in the machine, but nothing invokes it: no governance or institution operation invalidates a finding, and nothing consumes the resulting event. So when a provider is found spoofable, or a stand-in is found to have been accepted where it should not have been, there is no path from that discovery to the reliances whose basis consumed the finding — even though `reliance_link_basis` names every evidence id and the query is trivial. Links can only be suspended for `INVESTIGATION` by a relier who already knows. | Security / operations | M | H | **H** | The data to find affected links exists today, so the gap is an operation and a review task, not a model change. The machine's own doc already states the right behaviour — "opens review tasks for whatever consumed it. No decision is reversed automatically: that is a judgement, not a cascade" — so what is missing is the operation that invalidates, and the notice that opens the review. **Closed 2026-10-08 (Phase 2, P2.9).** `InvalidateEvidence` operation and route; the router consumes `EvidenceInvalidated`, notifies every relier whose link basis names the finding and opens a review task in each tenant (`review_tasks`), with no automatic suspension | A provider incident with no way to find what rested on it | Engineering | Closed (Phase 2) | 2 |

## 49. Architecture Quality Assessment

### 49.1 Method

- Fifteen dimensions from the Master Prompt, each scored 0–10 for the current baseline (BL, informed by
  EB and the engine) and for the architecture proposed in this package.
- Overall `/10` is the mean. Overall `/100` is the sum ÷ 150 × 100, rounded.
- **Caps on the proposal.** It is a design, not an implementation. No dimension above 8 is awarded
  where correctness depends on unwritten code, unvalidated ML, an unreviewed legal basis, or trusting the
  platform operator. Nothing is scored for sophistication of terminology.

### 49.2 Scores

| Dimension | Baseline | Proposed | Baseline rationale | Proposed rationale and cap |
|---|---|---|---|---|
| Domain model | 7 | 8 | Good decomposition; tenant/institution undefined; Check and Evidence duplicated; Identity Block contents vague | Aggregates, owners, invariants and ids explicit. Cap: unimplemented |
| State machines | 5 | 8 | Solid inventory; contradictions (`UPDATED`, OVD `SIGNED`); missing failure transitions; no guards or concurrency | 21 FSMs with full 11-column tables, kernel rules, generated tests. Cap: unexercised |
| Security | 4 | 7 | Split capture, consent forgery, enumeration endpoint, unanchored registry | 45-threat register with controls. Cap: operator trusted; no injection detection; unvalidated ML |
| Cryptography | 4 | 7 | Right principles; no algorithm, canonical form, AAD, compromise ordering; transfer AES gap | Ed25519 + strict JCS, domain separation, receipts, split AAD, envelope hierarchy. Cap: dev custody; not reviewed by an external cryptographer |
| Privacy | 4 | 7 | Principles good; relationships API; dictionary-attackable commitments; score in credential | Institution-scoped ids, issuer blindness, salted commitments, biometric rules, classification. Cap: linkability accepted; legal basis unreviewed |
| Credential architecture | 6 | 8 | Reasonable fields; immutability contradiction; no status distribution; no replay binding | Issuer record vs portable credential, receipts, status lists, presentation receipts, reliance cap. Cap: unimplemented |
| Identity graph | 4 | 7 | Connectivity idea right; semantics open; enumeration API; symmetric edges leak | Relier-owned presentation-derived links; 16 questions answered; non-transitivity enforced. Cap: limited functionality (no match-derived links) |
| Trust governance | 3 | 6 | Global chain with undefined root; no co-signature or checkpoints | Pinned root, certified ops keys, co-signatures, checkpoints, compromise procedure. Cap: platform-operated governance; quorum deferred |
| Consent | 3 | 7 | Boolean-like; RP-asserted; defective FSM | Scoped artefact, platform-rendered, bound to holder verification, single use, withdrawal. Cap: no holder-signed consent until Phase 2 |
| Revocation | 4 | 7 | "Checked at reuse" without mechanism | Signed status lists, freshness bounds, re-checks at authorization and release, cascades, notices. Cap: freshness window; single-node trust |
| Liveness integration | 4 | 6 | Seam described; engine realities (1:N, PII, decisions, untrained) not addressed | Contract v1, change list, conformance, provenance. Cap: engine not yet compliant or validated; licence blocker |
| ML separation | 6 | 8 | Principle stated; engine violates it | Signals only; thresholds in core; `provider_class` gates. Cap: depends on engine changes |
| Scalability | 5 | 6 | PostgreSQL-centred monolith is appropriate; no concurrency or outbox design | Outbox, SKIP LOCKED workers, per-tenant chains, partitioning plan. Cap: nothing measured |
| Operability | 4 | 6 | No runbooks, idempotency detail, or failure matrix depth | Failure matrix F1–F40, sweepers, reconciliation, compromise and root runbook stubs. Cap: no observability stack until Phase 2 |
| Enterprise readiness | 3 | 5 | Planning baseline only | Clear phase gates, ADRs, trust statement, risk register. Cap: no HSM/KMS, no legal review, no deployment, single-operator trust |
| **Total (of 150)** | **66** | **103** | | |

**CURRENT BASELINE SCORE: 4.4/10 and 44/100**

**PROPOSED ARCHITECTURE SCORE: 6.9/10 and 69/100**

### 49.3 Interpretation

- The baseline's weakness is not ambition but **mechanism**. Its most important claims (fresh holder
  binding, bank-signed trust, private graph, explicit consent) were not enforceable as specified.
- The proposal closes every CRITICAL finding **in design**. The remaining gap to 8–9/10 is deliberately
  not closable on paper:

| What would raise the score | Phase |
|---|---|
| Implemented and tested kernel, verifier and transfer flows (Gate 1A/1B evidence) | 1A, 1B |
| Custody outside the platform host (OpenBao/HSM); holder device-key binding; holder-signed consent | 2 |
| Validated PAD and matching with injection-attack detection; licensed weights | 3 |
| Adversarial harness results | 4 |
| Institution-operated agents, consortium governance, unlinkable presentation | 5 |
| Measured performance, DR, legal and compliance sign-off | 6 |

### 49.4 Final Architecture Assessment

| Area | Assessment |
|---|---|
| Separation of concerns | **Strong.** Session ≠ credential ≠ Identity Block; liveness ≠ holder match; encryption ≠ authenticity ≠ consent; graph ≠ identity truth |
| Highest residual risk (design) | Single-deployment operator trust, and unvalidated liveness/injection resistance. Both block real-world use in Phase 1 by design (`provider_class` gates, environment tags). |
| Highest residual risk (governance) | Scope and phase-gate discipline for a solo developer: mitigated by 1A/1B, but only if cuts are honoured |
| Highest residual risk (legal) | Biometric template reuse, retention vs withdrawal, weight licences |
| Recommendation | Accept ADR-001; pass the Phase 0 gate; implement 1A exactly as the roadmap intended; treat 1B as the proof of the central proposition inside one deployment; do not attempt real customer data until Phases 2–3 close the operator-trust and ML-validation gaps. |
