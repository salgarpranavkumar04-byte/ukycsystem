# ADR-003: Separate Identity Block and Credential

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1A (Identity Block), 1B (Credential)
- **Related:** [02 §7](../02-identity-blocks-and-reliance-graph.md#7-identity-block-architecture), [04 §14](../04-credential-and-presentation.md#14-credential-architecture)

## Context

An Identity Block answers "what does this institution currently hold as verified about its customer?".
A Credential answers "what did the issuer verify, when and how, and does it vouch for it portably?".
Conflating them makes the block either mutable proof or a portable data dump. The product owner requires
each institution to own its block and CDD (A1).

## Decision

- The **Identity Block** is institution-owned, never leaves the institution, is versioned immutably on CDD refresh, and stores encrypted claims.
- The **Credential** is issuer-signed, immutable, portable only through consented transfer, and contains commitments rather than claim values.
- Credentials reference `(block_id, block_version)` internally only, never in the portable payload.
- Block lifecycle changes cascade to credentials by explicit rules.

## Consequences

- **Positive:** CDD maintenance does not rewrite historical proof; the portable artefact stays minimal.
- **Negative:** cascade rules must be maintained; two representations of related data.
- **Neutral:** credential validity is bounded by `cdd_due_at`.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Credential = signed snapshot of the block | Leaks all block claims; forces re-signing on every CDD change |
| Block as global shared record | Violates A1 and the no-global-record principle |
