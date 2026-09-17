# ADR-006: Separate Initial KYC Liveness and Transfer-Time Liveness

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1A (initial), 1B (transfer)
- **Related:** [04 §16](../04-credential-and-presentation.md#16-initial-liveness), [04 §17](../04-credential-and-presentation.md#17-transfer-time-liveness)

## Context

Initial liveness proves a live person was present during original KYC. It says nothing about who is
present at a later reuse. Treating it as ongoing proof would let any holder of credential bytes exercise
the credential.

## Decision

- Liveness evidence carries `context ∈ {INITIAL_KYC, CREDENTIAL_PRESENTATION, …}`.
- Initial liveness evidence is consumed by its session, summarised in the credential as historical, and **cannot** satisfy the transfer gate `HG-LIVE-PRES`.
- Every transfer produces fresh liveness evidence bound to its own server challenge. That evidence is valid only within the transfer and consumed at authorization.

## Consequences

- **Positive:** reuse always requires current presence; historical evidence stays immutable.
- **Negative:** biometric capture at every reuse (holder friction, R-16).
- **Neutral:** the same provider contract serves both contexts.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Reuse initial liveness within a freshness window | Does not prove the presenter is the holder or is present |
| Skip liveness at reuse when a device key exists | Deferred: device keys are Phase 2 and combined with, not replacing, liveness for AL3 |
