# ADR-024: Liveness Provider Contract v1

- **Status:** Accepted (2026-09-16; proposed 2026-09-15). Integration approach selected by the product owner during planning.
- **Phase impact:** 1A (contract), 1B (adapter, conformance), Phase 3 (validated implementation)
- **Related:** [05 §19.2](../05-liveness-engine-integration.md#192-provider-contract-v1), [05 §19.3](../05-liveness-engine-integration.md#193-required-engine-change-list)

## Context

The engine is real and evolving in Colab, but in its current form it cannot be a uKYC provider. It has a
global 1:N gallery with PII, emits decisions, holds thresholds, has no provenance or challenge, has
untrained heads, and relies on non-commercial weights ([00 C2, C8, H9, H10](../00-baseline-critique.md#a-critical-findings)).

## Decision

- Define a stateless HTTP contract:
  - `liveness:evaluate`
  - `match:verify-1to1` (reference supplied per call; modes `LIVE_TO_REFERENCE_TEMPLATE`, `LIVE_TO_DOCUMENT_PHOTO`)
  - `templates:extract` (no persistence)
  - `model-info`, `health`
- Responses contain `MLSignal v1` signals, capture-integrity assertions (`challenge_observed`, `single_face_throughout`, `face_track_id`, `frames_digest`, `same_frames_as_liveness`) and mandatory provenance with `weights_digest`.
- Normative rules P1–P10: no decisions, no persistence, no 1:N, no leakage, structured errors, idempotency, signed responses.
- Publish the engine change list (E1–E22) and a conformance suite run by both the core and the engine CI.
- The core adapter always labels engine results `UNVALIDATED_MODEL` in Phase 1. Stand-ins implement the same contract.

## Consequences

- **Positive:** a clean seam; the engine can evolve independently; validation status is explicit on every evidence record.
- **Negative:** significant engine refactoring before integration; duplicated threshold configuration in the core.
- **Neutral:** the transport moves to gRPC in Phase 3 without changing semantics.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Adapter over current `/v1/registration` and `/v1/authentication` | Keeps 1:N gallery, PII and decisions |
| Move the engine into this monorepo now | Premature: ML platformisation is Phase 3 |
