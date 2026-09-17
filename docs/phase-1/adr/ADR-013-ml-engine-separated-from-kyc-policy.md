# ADR-013: ML Engine Separated from KYC Policy and Decisions

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1A (contract, stand-ins), 1B (adapter), Phase 3 (validated models)
- **Related:** [05](../05-liveness-engine-integration.md), [ADR-024](ADR-024-liveness-provider-contract-v1.md)

## Context

The existing engine returns `AUTHORIZED` / `UNAUTHORIZED`, applies thresholds internally, and runs a
global 1:N gallery. As shipped its heads are untrained ([00 C8](../00-baseline-critique.md#a-critical-findings)).
The cloud plan states "do not treat ML output as the final VERIFIED/REJECTED decision".

## Decision

- ML providers return **signals, assertions and provenance only**.
- The core's `SignalInterpreter` applies versioned thresholds to produce evidence results. The policy engine decides.
- Every evidence record carries `provider_class`; hard gates reject `STAND_IN` outside dev and `UNVALIDATED_MODEL` outside dev/test.
- ML-local thresholds are never policy.

## Consequences

- **Positive:** model changes never silently change decisions; unvalidated ML cannot affect real outcomes.
- **Negative:** the engine requires refactoring (E1–E22); thresholds are duplicated as core config.
- **Neutral:** the engine keeps its internal pipeline FSM, which is not exposed.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Consume engine decisions directly | ML becomes decision authority |
| Anti-corruption adapter mapping `AUTHORIZED` to PASS | Keeps 1:N gallery and PII; hides provenance |
