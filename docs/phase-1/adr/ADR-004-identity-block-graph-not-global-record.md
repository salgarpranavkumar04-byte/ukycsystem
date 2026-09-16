# ADR-004: Identity Block Graph Rather Than Global Customer Record

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1B (reliance links); Phase 5 (match-derived links, pairwise identifiers)
- **Related:** [02 §8](../02-identity-blocks-and-reliance-graph.md#8-identity-block-graph), [ADR-005](ADR-005-non-transitive-relationships.md), [ADR-021](ADR-021-relier-owned-presentation-derived-links.md)

## Context

Each institution may hold a block for the same person (A1). A global customer table or global
identifier would become a correlation engine and single point of privacy failure. The earlier baseline
drew a central "Identity Network" layer, which the product owner marked as wrong architecture.

## Decision

- No global customer identifier, person node, or cross-institution cluster table exists.
- Blocks are institution-scoped nodes. Connections are explicit edges between one institution's block and another institution's credential lineage, held by the platform with asymmetric visibility.
- Identifiers are institution-scoped (`subject_reference`, `lookup_index` keys). Portable artefacts carry no block ids.

## Consequences

- **Positive:** there is no enumeration surface; institution ownership is preserved; Phase 5 can add pairwise identifiers without migration.
- **Negative:** customers onboarded independently at two banks are not connected unless they present (`LINK_ONLY`); cross-institution fraud signals are limited.
- **Neutral:** the platform router is the only component resolving edges, and it is audited.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Global customer id shared by institutions | Correlation risk; roadmap Phase 5 explicitly forbids |
| Central identity network record per person | Rejected by product owner (A1); equivalent to a global record |
| Deterministic cross-institution blind index in Phase 1 | Privacy-sensitive matching belongs to Phase 5 with governance |
