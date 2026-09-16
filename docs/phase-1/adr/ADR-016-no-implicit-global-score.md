# ADR-016: No Implicit Global Score

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1A, 1B
- **Related:** [04 §14.1](../04-credential-and-presentation.md#141-two-records-one-credential), [ADR-022](ADR-022-portable-credential-vs-issuer-record.md)

## Context

If Bank A's numeric score travels in the portable credential and is combined with Bank B's transfer-time
evidence, a de facto global risk score emerges, enabling score shopping and cross-institution profiling
([00 H3](../00-baseline-critique.md#b-high-findings)).

## Decision

- The PortableCredential carries **no** score, tier, decision or internal reason codes. It carries per-claim assurance, verification methods, time and provenance.
- Scoring inputs are one institution's own evidence. Transfer pre-disclosure acceptance is policy over assertions, without scoring. Bank B's onboarding decision uses Bank B's own policy and optional own scoring.
- No component computes a score from more than one institution's outputs.

## Consequences

- **Positive:** institutions decide independently; less inference about customers.
- **Negative:** reliers cannot use the issuer's risk rating even when they would like to.
- **Neutral:** issuers keep full scoring detail internally for audit.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Include score in credential (baseline) | Implicit global score |
| Include tier only | Still a portable risk label |
