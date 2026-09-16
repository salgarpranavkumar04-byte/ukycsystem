# ADR-007: Separate Liveness and Holder Match Assertions

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1A, 1B
- **Related:** [04 §18.2](../04-credential-and-presentation.md#182-outcome-matrix), [ADR-020](ADR-020-single-capture-holder-verification.md)

## Context

"A live person is present" and "this live person is the credential subject" are different claims with
different failure meanings. A valid credential for Person A presented by live Person B must yield
liveness PASS and holder match FAIL.

## Decision

- Liveness and holder match are **separate evidence types**, gates (`HG-LIVE-PRES`, `HG-HOLDER`), audit records and failure terminals (`LIVENESS_FAILED`, `HOLDER_MISMATCH`).
- They are **produced from one challenge-bound capture** ([ADR-020](ADR-020-single-capture-holder-verification.md)), so separation of assertions never becomes separation of captures.
- Matching runs only after liveness PASS.

## Consequences

- **Positive:** precise failure semantics and fraud signals; no boolean "holder verified" shortcut.
- **Negative:** two provider calls per capture.
- **Neutral:** relying parties see only result classes.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Single `holder_verified` boolean | Hides which assertion failed; baseline and prompt forbid |
| Separate captures for each assertion (baseline endpoints) | Split-capture attack ([00 C1](../00-baseline-critique.md#a-critical-findings)) |
