# ADR-014: Scoring Engine Design Deferred; Contract and Stub Now

- **Status:** Accepted (2026-09-16; proposed 2026-09-15). Product owner decision recorded in the Master Prompt.
- **Phase impact:** 1A (contract + `score-stub-v0`); algorithm when scoring implementation begins
- **Related:** [09 §27](../09-scoring-and-policy-boundaries.md#27-scoring-boundary)

## Context

The committed roadmap asks for a layered `score-v1` in Phase 1, and the earlier baseline built it. The
product owner has decided to design scoring mathematics when the scoring engine is implemented. Freezing
weights and features now would bake in guesses.

## Decision

- Define `ScoringInput v1`, `ScoreResult v1` (versions, `input_hash`, status `GENERATED` / `NOT_SCORED` / `ERRORED`), error semantics and the `ScoringEngine` interface.
- Hard gates are evaluated by policy, outside and before scoring; scoring is never invoked on gate failure.
- Ship `score-stub-v0`: deterministic, bounded, labelled, not a risk measure, with `use_score=false` in policy v1.
- Keep the determinism test, bounds property and version metadata.

## Consequences

- **Positive:** the engine can be replaced without domain, FSM or API changes; no premature mathematics.
- **Negative:** Phase 1 decisions do not use a risk score; the roadmap exit criterion wording must change (ADR-001).
- **Neutral:** the Phase 0 `ScoreResult` fields are retained inside `score_components`.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Implement roadmap `score-v1` weights now | Contradicts product owner decision |
| No scoring contract at all | Later insertion would change session FSM and decision records |
