# ADR-001: Advanced Phase 1 Core, Delivered as Phase 1A and Phase 1B

- **Status:** Accepted (2026-09-16; proposed 2026-09-15). Accepted by the product owner together with the Phase 0 gate.
- **Phase impact:** Amends `docs/identity-gateway-roadmap.md` Phase 1 exit criteria and moves narrow parts of Phase 2 and Phase 5 earlier (see [16 Roadmap Reconciliation](../16-phase-boundaries-and-roadmap.md#roadmap-reconciliation)).
- **Related:** [00 H8](../00-baseline-critique.md#b-high-findings), [16 §43](../16-phase-boundaries-and-roadmap.md#43-phase-boundaries), [ADR-014](ADR-014-scoring-engine-deferred-design.md)

## Context

The committed roadmap defines Phase 1 as a single-institution walking skeleton. It places real crypto in
Phase 2, real ML in Phase 3, and consent plus cross-institution reuse in Phase 5. The new baseline expands
Phase 1 into the complete reusable-KYC core, so the product's central proposition (Bank A signs, Bank B
verifies after fresh holder verification and consent) is proven early, with later infrastructure behind
stable contracts. The project rule (`CLAUDE.md`) requires strict phase order and full gates. Phase 0 has
not yet passed its gate. The team is one developer.

## Decision

1. Adopt the **advanced reusable-KYC core** as the Phase 1 domain scope rather than a minimal walking skeleton.
2. Deliver it as two sub-phases, each with a full Phase Gate:
   - **Phase 1A:** the roadmap's original Phase 1 intent. FSM kernel, audit, crypto library, verification with stand-ins, hard gates + `score-stub-v0` + policy, Identity Block.
   - **Phase 1B:** issuer signing via agents, trust registry, issuance and status lists, isolated verifier, holder channel, transfer consent and authorization, single-capture holder verification, delivery, reuse onboarding, reliance links, liveness adapter. All within one deployment hosting simulated institutions.
3. Items from later phases move earlier **only in minimal form** where Phase 1 genuinely depends on them (reconciliation table). Custody hardening, HPKE, WebAuthn, validated ML, adversarial mocks, the multi-node trust mesh and production operations stay in their phases.
4. The roadmap, tech-stack and cloud-plan documents are amended **only after** acceptance of this ADR. Phase 1 remains locked until the Phase 0 gate passes.

## Consequences

- **Positive:**
  - The central proposition is exercised end to end before hardening, so contract risk surfaces early.
  - Later phases become additive (seams defined).
  - Gate 1A preserves the original roadmap discipline.
- **Negative:**
  - Phase 1 is substantially larger than the committed plan (risk R-01).
  - Roadmap documents must change.
  - Some Phase 2/5 capabilities exist in narrow form earlier, which must not be mistaken for their hardened versions.
- **Neutral:** the Phase 1 exit criterion "deterministic score-v1" is amended to "reproducible decision via the scoring contract and `score-stub-v0`".

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Keep the minimal walking skeleton; reuse only in Phase 5 | Defers validation of the core product claim to the most complex phase; contracts for signing, consent and holder binding would be guessed |
| Single advanced Phase 1 without split | No reachable gate for a solo developer; violates the spirit of phase gating |
| Build everything in Phase 1 including OpenBao, HPKE, WebAuthn, validated ML | Implementation dump of later phases; explicitly forbidden by the project rule and the Master Prompt |
