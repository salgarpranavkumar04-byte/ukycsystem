# B2B Identity Gateway — Solo-Developer Production Roadmap

**Team:** 1 developer
**Sequencing:** Core → ML → Mocks → Trust Mesh → Production Ops
**Principle:** Every phase must leave the system in a state you could reasonably call "done for now" — reproducible, tested, and honest about what it does and doesn't guarantee. "Production-grade" is not a single milestone; it's a bar every phase re-clears (see the checklist at the end).

---

## 0. How This Plan Adapts the Original Spec

The source documents assumed two developers working in parallel (Core owner + Mock owner), coordinating through `/packages/shared-schemas`. With one developer, parallelism isn't available — but the *discipline* of writing to a stable internal contract first is still worth keeping, because:

- It's what lets you swap a stub for a real ML model, or a mock provider for a real one, without rewriting the orchestrator.
- It's what makes Phase 4 (Mocks) meaningful even though it comes *after* Core and ML instead of alongside them.

So: you'll act as both roles sequentially, but the contract boundary in `/packages/shared-schemas` stays real from day one.

**Order you specified — Core → ML → Mocks:** this is a reasonable and deliberate deviation from the source doc (which mocks concurrently with core so two people aren't blocked on each other). Solo, doing Core first with throwaway stand-ins, then ML, then a *proper* adversarial Mock layer to stress-test both, is arguably better than mocking first — you're not guessing at provider contracts before you know what Core and ML actually need from them.

---

## 1. Phase Map

| Phase | Focus | Depends on | Exit criteria |
|---|---|---|---|
| 0 | Foundations | — | Repo, contracts, local infra running |
| 1A | Core onboarding skeleton (single institution) | 0 | End-to-end single-institution flow with stand-ins, hard gates, `score-stub-v0`, encrypted versioned Identity Block, hash-chained audit |
| 1B | Reusable credential core (simulated institutions) | 1A | Bank A signs, Bank B verifies via trust registry + status list, consented single-capture holder verification, delivery, reliance links |
| 2 | Core hardening | 1B | Key custody outside the host (OpenBao), HPKE delivery, WebAuthn holder binding, webhooks, step-up, observability, threat model v1 mapped to code |
| 2B | Institution custody & institution-driven reuse | 2 | Institutions hold documents, videos, claims and credentials; uKYC holds anchors, commitments and metadata; a relier reuses only after verifying the government signature, the original institution's signature, the uKYC anchor and status — no holder app |
| 3 | AI/ML platform | 2B | Real liveness, document AI, matching feed real scoring features |
| 4 | Mock ecosystem | 3 | Adversarial test harness Core+ML survive |
| 5 | Multi-institution trust mesh + ledger | 4 | Cross-institution reuse + consent, privacy-preserving |
| 6 | Production ops & scale | 5 | Deployed, measured, DR-tested, legally reviewed |

Phases 0–3 are where most of the "does this system actually work" risk lives. Phases 5–6 are large and important but should **not** block getting Phases 0–3 solid — the source doc is explicit about this (§84, §24 in the ML doc): don't let consortium/blockchain ambition gate a working single-institution flow.

> **Amendment (2026-09-16, ADR-001 accepted).** Phase 1 was originally a single-institution walking
> skeleton. It is now delivered as **Phase 1A** (that original scope, unchanged in intent) followed by
> **Phase 1B**, which builds the reusable-credential core — issuer signing, trust registry, consent,
> holder verification and credential reuse — inside one deployment hosting simulated institutions.
> Each sub-phase has its own full Phase Gate. Narrow parts of Phases 2 and 5 move earlier in minimal
> form only; the rest of those phases is unchanged. The reasoning, the item-by-item reconciliation and
> the justification for each moved item are in
> [`docs/phase-1/16-phase-boundaries-and-roadmap.md`](phase-1/16-phase-boundaries-and-roadmap.md) and
> [`ADR-001`](phase-1/adr/ADR-001-advanced-phase-1-core.md). The full architecture is in
> [`docs/phase-1/`](phase-1/README.md).

> **Amendment (2026-10-08, product-owner decision; ADR-027 – ADR-030).** A new **Phase 2B — Institution
> Custody & Institution-Driven Reuse** is inserted between Phase 2 and Phase 3. Institutions become the
> holders of their customers' KYC data and credentials; uKYC becomes the identity and trust layer; the
> holder channel is frozen for new flows. Two narrow items move earlier by explicit decision: **mock
> institution nodes** (from Phase 4, only as far as Phase 2B needs separate institutions to exist) and
> **identity resolution with cross-institution reuse** (from Phase 5, without any ledger — the consortium
> ledger and multi-party governance stay in Phase 5). The trust registry is not redesigned. Plan and
> audit: [`docs/target-architecture/`](target-architecture/README.md); phase scope:
> [`docs/phase-2b/`](phase-2b/README.md).

---

## 2. Phase 0 — Foundations

**Goal:** boring, correct scaffolding. Nothing clever here.

- [ ] Monorepo initialized with a trimmed version of the original structure:
  ```
  /apps/api-gateway
  /apps/verification-orchestrator
  /packages/shared-schemas
  /packages/scoring-engine
  /packages/policy-engine
  /infrastructure/docker
  /docs
  /tests
  ```
  (Everything else — `ai-liveness`, `mock-services`, `contracts/ledger`, SDKs — gets added when its phase starts. An empty folder you're not touching yet is just noise.)
- [ ] Stack decisions locked for Phase 0–2 (revisit nothing below without a reason):
  - **Backend:** Go, for the core services.
  - **Crypto:** vetted Go libraries only for now (e.g. `golang.org/x/crypto`, an HPKE implementation). **Rust/FROST is explicitly deferred to Phase 5** — you don't have a threshold-signing use case until multiple institutions/consortium members exist. Standing up a Rust/FFI boundary before you need it is exactly the kind of unjustified complexity the spec warns against (§31, §86 of the master doc).
  - **DB:** PostgreSQL. **Cache/ephemeral:** Redis.
  - **Schema format:** start with JSON Schema + OpenAPI for `shared-schemas` (protobuf is easy to add later if you introduce gRPC internally; don't pay that cost before you have more than one internal service worth talking gRPC to).
- [ ] `docker-compose.yml`: Postgres + Redis + api-gateway skeleton.
- [ ] Migration tooling (e.g. `golang-migrate`) with an initial empty migration.
- [ ] CI: lint + unit test + build on every push. No deploy step yet.
- [ ] `shared-schemas` v0: define (as JSON Schema, not implemented yet) —
  `VerificationSession`, `Evidence`, `Feature`, `ScoreResult`, `PolicyDecision`, `AuditEvent`. These will change; that's fine — version them (`v0`) from the start so later changes are visible diffs, not silent breaks.

**Exit criteria:** `docker compose up` gives you Postgres + Redis + a gateway that responds to `/healthz`. CI is green on an empty-but-real pipeline.

---

## 3. Phase 1A — Core Onboarding Skeleton (single institution)

**Goal:** prove the entire onboarding pipeline end-to-end with deliberately simple stand-ins for anything not built yet. This is the single most important phase to get *architecturally* right, because everything downstream plugs into these seams.

> Detailed design: [`docs/phase-1/`](phase-1/README.md). Epics P1.0–P1.5 in
> [§44 of the phase-boundaries doc](phase-1/16-phase-boundaries-and-roadmap.md#44-implementation-roadmap).
> The items below are the roadmap-level commitments; the Phase 1 package refines each one.

### 3.1 Session state machine (§41 of master doc)
- [ ] States: `CREATED → DOCUMENT_PENDING → DOCUMENT_VERIFIED → LIVENESS_PENDING → LIVENESS_VERIFIED → IDENTITY_PENDING → IDENTITY_VERIFIED → SCORING → DECISION_MADE`, plus terminal `VERIFIED / REJECTED / MANUAL_REVIEW / EXPIRED / CANCELLED`.
- [ ] Explicit transition table; illegal transitions rejected with a structured error, not a silent no-op.
- [ ] Every transition emits an `AuditEvent` (event_id, session_id, from_state, to_state, actor, timestamp — no PII).

### 3.2 API Gateway (minimal)
- [ ] Session creation endpoint, per-tenant API key auth (full OAuth2/OIDC is Phase 2 — don't build it twice).
- [ ] `Idempotency-Key` support on mutating endpoints from day one — retrofitting this later is painful.
- [ ] Structured error model (§76): `{code, message, retryable, request_id}`.

### 3.3 Verification Orchestrator
- [ ] Define the `IdentityProvider` and `DocumentVerifier` interfaces (§6) now, even though nothing real implements them yet.
- [ ] Phase-1 implementations are **explicitly labeled stand-ins**, not "mocks" in the spec's sense — just enough to return a canned `NormalizedIdentityEvidence` / `DocumentVerificationResult` so the pipeline runs:
  ```go
  // PHASE1 STAND-IN — replace with real ML (Phase 3) and adversarial
  // mocks (Phase 4). Do not add scenario logic here; that belongs
  // to the real Mock Ecosystem later.
  ```

### 3.4 Scoring boundary — **amended 2026-09-16 (ADR-014)**
The layered pipeline stays exactly as below, and hard gates are implemented for real. What changed: the **mathematical model is deferred** to the phase in which the scoring engine is actually designed. Phase 1A ships the contract plus a deterministic, clearly labelled stub.

```
Evidence → Signal → Feature → Hard Gates → [Scoring Engine] → ScoreResult → Policy → Decision
```

- [ ] Hard gates evaluated **outside and before** scoring; a gate failure means the engine is never called (§15). Full catalogue in [`09 §28.2`](phase-1/09-scoring-and-policy-boundaries.md#282-hard-gate-catalogue).
- [ ] `ScoringEngine` interface + `ScoringInput v1` / `ScoreResult v1` contracts, with `status = GENERATED | NOT_SCORED | ERRORED`.
- [ ] `score-stub-v0`: deterministic, bounded `[0,1000]`, `tier="STUB"`, `use_score=false` in policy. Not a risk measure.
- [ ] Weights, features, calibration and tiers: **deferred**, designed when the scoring engine is built. `score-v1` in §9 below shifts accordingly.
- [ ] `ScoreResult` audit record keeps its shape: `score, tier, model_version, policy_version, feature_schema_version, input_hash (keyed), reason_codes`.
- [ ] Determinism test: identical input → identical result, every run, forever (until you deliberately bump `model_version`).

### 3.5 Policy Engine v1
- [ ] Outcomes: `VERIFIED`, `MANUAL_REVIEW`, `REJECTED` (defer `STEP_UP_REQUIRED` to Phase 2, since step-up needs WebAuthn/re-evaluation machinery that isn't built yet).
- [ ] Risk tiers as configurable policy, not hard-coded constants (§20).

### 3.6 Data model (Postgres)
- [ ] `Tenant, VerificationSession, Evidence, Feature, ScoreResult, Decision, AuditEvent` — UUIDs, FKs, tenant_id on everything.

### 3.7 Tests
- [ ] State machine: every legal transition succeeds, every illegal one is rejected.
- [ ] Scoring: determinism, bounds (`0 ≤ score ≤ 1000`), hard-gate-cannot-be-overridden-by-score.
- [ ] End-to-end: create session → feed stand-in evidence → get decision + full audit trail.

**Exit criteria (Gate 1A):** you can create a session, push it through the whole pipeline with labelled stand-in evidence, and get a reproducible, auditable decision with reason codes, ending in an activated, encrypted, versioned Identity Block with a hash-chained audit trail — no ML, no issuer signing yet, no blockchain, one institution. Full checklist: [`16 §44.1`](phase-1/16-phase-boundaries-and-roadmap.md#441-gate-checklists).

---

## 3B. Phase 1B — Reusable Credential Core (simulated institutions)

**Goal:** prove the product's central proposition inside one deployment: KYC performed once by Bank A becomes a signed, auditable credential that Bank B can rely on after fresh holder verification and explicit consent.

Epics P1.6–P1.13. Detailed design in [`docs/phase-1/`](phase-1/README.md); the highlights:

- [ ] **Institution signing agents** (ADR-018): per-institution key custody in a separate process; the core never holds a bank signing key.
- [ ] **Trust registry** (ADR-009): append-only hash chain, pinned offline root, root-certified operational keys, institution co-signatures on key registration, signed checkpoints.
- [ ] **Issuance** (ADR-019): Ed25519 over strict RFC 8785 JCS, transparency receipts, issuer-signed status lists, immutable credentials with lineage.
- [ ] **Isolated verifier**: sees only credential bytes, a registry snapshot and status lists; enforced by `depguard` and a restricted DB role.
- [ ] **Holder channel + consent** (ADR-020): platform-rendered consent, single challenge-bound capture producing separate liveness and 1:1 holder-match evidence, consent granted only with a verified holder.
- [ ] **Transfer + delivery**: signature and status verified before any biometric capture; re-checks at authorization and release; claims materialised into the relying institution's own custody.
- [ ] **Reuse onboarding + reliance links** (ADR-021): relier-owned, presentation-derived, non-transitive; the issuer never learns who relied.
- [ ] **Liveness Provider Contract v1** (ADR-024): signals only, never decisions; engine results labelled `UNVALIDATED_MODEL` and blocked outside dev/test.

**Exit criteria (Gate 1B):** Bank A's agent issues a receipted credential; Bank B verifies it independently, the holder consents and passes single-capture verification, claims are delivered, Bank B completes its own reuse onboarding, and a reliance link exists — with every failure path terminating explicitly and audibly. Full checklist: [`16 §44.1`](phase-1/16-phase-boundaries-and-roadmap.md#441-gate-checklists).

---

## 4. Phase 2 — Core Hardening

**Goal:** the parts of "production-grade" that are pure engineering discipline, independent of ML or multi-institution complexity.

- [ ] **Document delivery encryption** (§35): HPKE (RFC 9180) to the relying institution's registered encryption key — not "AES with the bank's public key". *(Amended: AES-256-GCM envelope encryption **at rest** already lands in Phase 1A, because Phase 1 persists real claim data and biometric templates. Phase 2 adds push delivery and moves key custody into OpenBao.)*
- [ ] **Webhook security** (§36): signing, timestamp, nonce/idempotency, replay prevention, retry with backoff, dead-letter queue.
- [ ] **WebAuthn/passkeys** (§33) via a vetted library — never hand-rolled.
- [ ] **Step-up flow** (§22): `STEP_UP_REQUIRED` outcome, additional-evidence submission, full decision history preserved (initial score → step-up → final score, both visible in audit).
- [ ] **Policy engine v2**: signal-precedence rules for conflicts (§28) — configurable, not hard-coded ordering; weight validation (non-negative, finite, sum-to-1 where required, unknown feature IDs rejected).
- [ ] **Secrets**: out of code/Docker/logs; env-injected locally, real secret manager path documented even if not yet deployed.
- [ ] **Observability**: OpenTelemetry tracing, structured logs with a PII-scrubbing layer enforced at the logging boundary (not "please remember not to log PII").
- [ ] **Rate limiting** at the gateway.
- [ ] **Threat model v1** (§46): work through the first ~10 threats (fake/stolen/synthetic identity, session hijacking, webhook replay, credential theft, insider abuse, DB compromise) and map each to a control that exists in the code *by this point* — not a control you plan to add later.
- [ ] **Property-based tests** for scoring: no NaN/Infinity, hard-reject can never yield VERIFIED, irrelevant-evidence changes don't move the score, penalties respect max-effect caps.

**Exit criteria:** a tenant can register a webhook + encryption key, complete a `STEP_UP_REQUIRED → VERIFIED` flow, and receive a correctly encrypted/signed document — with tracing and audit end to end, zero PII in logs.

---

## 5. Phase 3 — AI/ML Platform

**Goal:** replace Phase-1 stand-ins with real evidence generators, one at a time, without ever letting ML make the final decision.

- [ ] `ml-inference-gateway` (Python/FastAPI + ONNX Runtime), standard `MLSignal` contract (§40): `{signal_id, signal_type, value, confidence, quality, model_id, model_version, reason_codes}`.
- [ ] **Face quality + passive liveness/PAD**: start from a validated open model; log `model_id`/`model_version`/dataset version on every result. The pass/fail line is a **policy-configurable, explicitly unvalidated-until-tested** threshold — not a hard-coded constant.
- [ ] **Document AI**: OCR + classification + a basic tamper signal. Every extracted field carries `{value, confidence, source, validation_status}` (§7) — OCR output is evidence, not truth (§37).
- [ ] **Face embedding + 1:1 matching**: threshold is versioned, calibrated, auditable config — never `cosine ≥ 0.95` hard-coded (§9, §34).
- [ ] **Feature Normalizer**: wires real ML signals into the Scoring Engine — this is where `score-v1` becomes `score-v2` (new `model_version` + `feature_schema_version`, never a silent behavior change).
- [ ] **Model registry**: a Postgres table is enough at this scale — `model_id, version, artifact_hash, dataset_version, metrics, approval_status`.
- [ ] **Rollback path**: keep the previous validated model artifact addressable and swappable.
- [ ] **Monitoring**: latency, error rate, confidence distribution — never raw biometric images in any log/metric/trace.

**Exit criteria:** a real face + real document produce genuine ML-derived features that flow into a score whose reason codes reference real liveness/document outcomes; bumping a model version doesn't retroactively change old `ScoreResult` records.

---

## 6. Phase 4 — Mock Ecosystem / Adversarial Test Harness

**Goal:** now that Core and ML exist for real, build the *actual* mock system from the spec — proper simulators sitting behind the same `shared-schemas` contracts a real provider integration would use, deliberately misbehaving.

- [ ] Mock Identity Provider, Mock Document Provider, Mock Credit Bureau, Mock Bank HSM (SoftHSM/PKCS#11), Mock Webhook Receiver.
- [ ] Scenario injection (§19, §67, §74): `SUCCESS, TIMEOUT, INVALID_SIGNATURE, MALFORMED_RESPONSE, LOW_CONFIDENCE, HIGH_RISK, REPLAY, DUPLICATE, PROVIDER_UNAVAILABLE, CONFLICTING_MODELS`, selectable per test run (e.g. `MOCK_IDENTITY_PROVIDER_SCENARIO=TIMEOUT`).
- [ ] Exercise every failure-handling path from §56 against these mocks specifically: timeout, retry-with-backoff, circuit breaker, idempotency, explicit `UNKNOWN` (not silently-zero) states.
- [ ] Contract tests: Core's provider adapters correctly normalize *every* scenario — including malformed ones — without a panic or a silent pass.
- [ ] Never generate real-looking national ID numbers in mock data — UUIDs only (§49, §68, §70).

**Exit criteria:** Core + ML survive the full adversarial suite — no unhandled crash, no incorrect `VERIFIED`, no silently-wrong score — and you have a standing environment to re-run this suite against every future change.

---

## 7. Phase 5 — Multi-Institution Trust Mesh + Consortium Ledger

**Goal:** the highest-complexity, most privacy-sensitive layer. Start only once 0–4 are solid.

- [ ] Pairwise / institution-scoped identifiers (§9.3) — no single global identifier handed to every institution.
- [ ] Blind indexing (§9.4–9.5) implemented as what it actually is — **keyed hashing (HMAC) for deterministic matching**, documented explicitly as *not* zero-knowledge, with institution-scoped secrets in KMS, not code.
- [ ] Consent engine (§9.9): explicit, purpose-bound, recipient-bound, scope-bound, time-bound, revocable, auditable — no generic "I agree."
- [ ] Cross-institution identity-reuse flow (§9.8, §12) and risk-signal propagation (§9.12–13): the same signal can legitimately produce different outcomes at different institutions, decided by each institution's own policy — never a shared global score exposed wholesale.
- [ ] Turn the "who knows what" visibility matrix (§15) into an enforced authorization policy, not a doc comment.
- [ ] **Ledger decision point:** before adopting Hyperledger Fabric (or similar) solo, seriously evaluate a simpler alternative — a hash-chained, append-only Postgres audit table with the same on-chain/off-chain data discipline (§10.3). A permissioned blockchain brings real operational overhead (node ops, MSP/PKI, consensus tuning) that may not be justified until there are genuinely independent institutions running their own infrastructure. This is the "don't pick a framework because it's mentioned" evaluation the spec itself asks for (§10.2) — worth revisiting explicitly when you reach this phase, with real institution count and governance requirements in hand.
- [ ] Automated check that rejects any PII-shaped field before it reaches the ledger/chain writer, whichever storage you land on.

**Exit criteria:** two simulated institutions can reuse a verified subject's evidence with explicit consent, neither learns of the other's relationship with that subject, and a risk signal from one produces independently-policed outcomes at each.

---

## 8. Phase 6 — Production Operations & Scale

- [ ] Kubernetes deployment, autoscaling, network policies, ingress; secrets via a real KMS/HSM (not local env files).
- [ ] Full threat-model pass across all 22 threats (§46): attack → control → detection → response → audit evidence, for each.
- [ ] Load testing with **measured**, not assumed, p50/p95/p99 for session creation, scoring, liveness inference, webhook/document delivery.
- [ ] Disaster recovery: RPO/RTO defined, backup **and restore** actually rehearsed, key-recovery procedure tested — not just documented.
- [ ] Formal compliance review with qualified legal/compliance counsel for your actual target jurisdictions and relying-entity types. The architecture is built to support this (versioned policy, auditability, data minimization) — the legal sign-off itself isn't an engineering deliverable and shouldn't be treated as satisfied just because the architecture is compliant-*shaped*.
- [ ] SDK expansion beyond the initial web SDK (iOS/Android/React Native/Flutter) once the API contract has been stable for a while.

---

## 9. Scoring Engine: How It Evolves Across Phases

Since you flagged this as something you'll keep advancing — here's the intended trajectory so each change is a version bump, not a rewrite:

| Version | Introduced | What changes |
|---|---|---|
| `score-stub-v0` | Phase 1A | Contract only: deterministic, bounded, labelled stub. Hard gates are real; `use_score=false`. Not a risk measure (ADR-014) |
| `score-v1` | When the scoring engine is designed | Features, weights, normalisation, bounded adjustment, tiers, calibration — the work deliberately deferred out of Phase 1 |
| `score-v2` | Phase 3 | Real ML-derived features (liveness, document authenticity, biometric match) with genuine confidence/quality/freshness weighting |
| `score-v3`+ | Phase 5–6 | Cross-institution risk-signal features, consortium reputation feature category, richer conflicting-signal precedence |
| ML-assisted (optional, future) | Post-Phase 6 | Deterministic rules stay authoritative; an ML model runs alongside as a *challenger* signal, never replacing the policy layer (§66 of ML doc) |

Every version bump: new `model_version` and/or `policy_version`, old `ScoreResult` records keep their original version tags, and a short note in `/docs/scoring/CHANGELOG.md` says *why*.

---

## 10. Cross-Cutting "Production-Grade" Checklist (re-check every phase)

- [ ] Correctness — behavior matches the documented contract
- [ ] Security — no placeholder crypto, no hard-coded secrets/thresholds
- [ ] Determinism — same input, same output, until a version bump
- [ ] Observability — traced, logged, PII-scrubbed
- [ ] Testing — unit + integration + (where relevant) property-based
- [ ] Failure handling — explicit `UNKNOWN`, no silent defaults to zero/pass
- [ ] Versioning — model/policy/schema versions recorded on every audit record
- [ ] Config — nothing environment-specific hard-coded
- [ ] Auditability — every important operation leaves a PII-free audit trail

---

## 11. Immediate Next Steps

1. Scaffold the trimmed monorepo (§2 above) and get `docker compose up` working.
2. Write `shared-schemas` v0 for the six core entities.
3. Build the session state machine — this is the piece everything else in Phase 1 plugs into.
4. Then: API Gateway → Orchestrator with stand-ins → Scoring Engine v1 → Policy Engine v1.

---

## 12. Open Decisions to Revisit at the Right Phase

- **Target jurisdiction(s)** for eventual real identity-provider integrations (affects which real providers you'd integrate in a post-Phase-6 "go live" step — out of scope until then).
- **Cloud provider / KMS vendor** — not needed until Phase 6, don't pre-decide.
- **Whether a real permissioned blockchain is justified at all** — explicitly revisit in Phase 5 with real numbers (how many independent institutions, what governance they actually require) rather than assuming it up front.
