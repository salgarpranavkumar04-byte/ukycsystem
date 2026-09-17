# ADR-002: Separate Lifecycle State Machines

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1A (kernel), 1B (trust and transfer FSMs)
- **Related:** [10 §29](../10-state-machines.md#29-state-machine-inventory), [ADR-025](ADR-025-static-fsm-tables-and-transactional-audit.md)

## Context

A single session FSM cannot represent document, credential, key, consent, link and delivery lifecycles
without becoming unmaintainable (EB p.7). The baseline lists separate FSMs, but several contradict each
other or duplicate truth: Check and Evidence share one FSM; the Identity Block has `UPDATED` as a state;
OVD purge sits beside revocation ([00 H6](../00-baseline-critique.md#b-high-findings)).

## Decision

Model **21 independent lifecycles** ([10 §29](../10-state-machines.md#29-state-machine-inventory)), each
owned by one domain service, including:

- Check separate from Evidence
- OVD Record separate from Raw Document Material
- Issuance Job separate from Credential
- Consent separate from Authorization
- Delivery as its own lifecycle
- Reliance Link and Holder Biometric Reference as new lifecycles

The orchestrator coordinates lifecycles, and cross-aggregate effects are explicit cascades in one
transaction. Versions of immutable data (block versions, credential lineage) are not states.

## Consequences

- **Positive:** each lifecycle is testable exhaustively; there is no state explosion; failure paths are explicit.
- **Negative:** more tables and cross-aggregate transactions; lock ordering is required.
- **Neutral:** Phase 0 `VerificationSession` enum names are retained and extended.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| One session FSM with sub-statuses | Mixes independent lifecycles; illegal combinations become representable |
| Event-sourced aggregates without explicit FSM tables | Harder to audit legality; baseline and roadmap require explicit transition tables |
