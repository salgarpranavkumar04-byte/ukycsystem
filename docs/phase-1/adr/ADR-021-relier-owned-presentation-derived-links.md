# ADR-021: Relier-Owned, Presentation-Derived Reliance Links

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1B; match-derived links Phase 5
- **Related:** [02 §8](../02-identity-blocks-and-reliance-graph.md#8-identity-block-graph), [02 §9](../02-identity-blocks-and-reliance-graph.md#9-link-semantics)

## Context

Blocks must be connectable per person (A1), without enumeration, without the issuer learning its reliers
(roadmap Phase 5 exit criterion), and without probabilistic matching in Phase 1. Baseline links were
symmetric, proposed without a defined proposer, and exposed via a relationships endpoint
([00 C7](../00-baseline-critique.md#a-critical-findings)).

## Decision

- A link is created **only** when a relying institution's `ONBOARDING_REUSE` session reaches `VERIFIED` using a `DELIVERED` transfer. It is born `ACTIVE`. There is no link-creation API, and a DB trigger enforces the basis.
- The link is **owned by the relier** and directional: from the relier block to an opaque `issuer_lineage_ref`. The issuer sees nothing, and the platform router alone resolves lineage refs to route issuer status notices.
- One link per `(relier_block, lineage)`. Later presentations append basis rows and extend `reliance_valid_until`.
- Lifecycle: `ACTIVE ↔ SUSPENDED → REVOKED`; `EXPIRED`; `RETENTION_ONLY`; `CLOSED`. States `PROPOSED` and `MATCH_EVIDENCE_PENDING` are reserved for Phase 5 match-derived links.
- The `LINK_ONLY` purpose connects pre-existing customers without claim delivery.

## Consequences

- **Positive:** every edge is consented, holder-verified and signature-backed; there is no discovery surface; the issuer is blind; non-transitivity is structural.
- **Negative:** no linking without a presentation; no relier-to-issuer risk signals; the platform router is privileged (audited).
- **Neutral:** meets A1 with asymmetric visibility rather than a shared network record.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Bilateral links approved by both institutions | Issuer learns reliers; issuer can block portability |
| Match-derived links via blind index in Phase 1 | Correlation risk; Phase 5 scope |
| No links at all | Loses status-notice routing and CDD continuity |
