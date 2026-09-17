# ADR-005: Non-Transitive Relationship Semantics

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1B
- **Related:** [02 §9.4 Q15–Q16](../02-identity-blocks-and-reliance-graph.md#94-answers-to-the-sixteen-hard-questions), [04 §14.6](../04-credential-and-presentation.md#146-reliance-based-issuance-cap-non-transitivity)

## Context

If A→B and B→C implied A→C, assurance and data could propagate without holder consent or verification at
each hop, and false links would amplify. The baseline states non-transitivity as a default but gives no
enforcement mechanism.

## Decision

1. Links point from a relier block to an issuer **credential lineage**, not to blocks, so paths cannot be composed.
2. The router routes notices only along direct links.
3. Credentials issued on reliance alone carry `evidence_basis=RELIANCE` and an upstream digest, with claim assurance and validity capped at the upstream values. Default relier policy rejects `RELIANCE` basis; default issuer policy does not issue on reliance alone.
4. Any transitive relationship type requires its own ADR and justification.

## Consequences

- **Positive:** no assurance laundering; each reliance requires a consented, holder-verified presentation.
- **Negative:** customers must present again for each new relier.
- **Neutral:** future transitive semantics remain possible, but only explicitly.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Transitive closure with decay | Implicit trust propagation; hard to explain and revoke |
| Non-transitivity by policy text only | Unenforceable; baseline weakness |
