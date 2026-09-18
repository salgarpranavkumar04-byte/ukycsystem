# ADR-026: KYC Change Propagation — Issuer-Owned Change, Platform-Routed, Consent-Bound Delivery

- **Status:** Proposed (2026-09-18), from a product-owner requirement
- **Phase impact:** 1B (epic P1.14). Phase 1A foundations: subject reservation and duplicate classification (2026-09-18)
- **Related:** [18](../18-kyc-change-propagation.md), [02 §7.3, §8.4](../02-identity-blocks-and-reliance-graph.md#73-versioning-and-cdd-refresh), [04 §14.5](../04-credential-and-presentation.md#145-immutability-and-re-issuance), [ADR-005](ADR-005-non-transitive-relationships.md), [ADR-015](ADR-015-immutable-historical-credentials.md), [ADR-021](ADR-021-relier-owned-presentation-derived-links.md)

## Context

Verified customer information can legitimately change after it has been signed and reused by other
institutions. The architecture already makes credentials immutable, re-issues through a `supersedes` lineage,
and routes coarse status notices to reliers. It had no first-class change process, no per-dependent
delivery tracking or acknowledgement, and no ordering rule for a dependent receiving updates out of order.

## Decision

- **A change is a record, not an edit.**
  - A KYC change is an issuer-owned aggregate (`kyc_changes`). It re-verifies through a change-scoped CDD
    refresh, appends a block version, and re-issues affected credentials with `supersedes` and a signed,
    monotonic `lineage_seq`.
  - Non-material changes supersede the predecessor; material changes revoke it.
  - No historical block version, credential, score or decision is modified or described as reversed.
- **Propagation is platform-routed, and the issuer stays blind.**
  - `KYCIdentityChanged` is committed with the successor credential in one transaction and outbox row.
  - The platform router resolves dependents from reliance links and its own mapping, in the platform
    tenant. It tracks one `change_notification` per eligible dependent through
    `PENDING → DISPATCHED → DELIVERED → ACKNOWLEDGED`, with `RETRY_PENDING`, `FAILED`, `EXPIRED` and
    `SUPERSEDED`.
  - Bank A sees nothing of it.
- **Minimal notice, consent-bound delivery.**
  - Notices carry no claim values, only claim names within the relier's disclosed scope.
  - The successor is delivered only under a standing, holder-granted `UPDATE_DELIVERY` authorisation (opt-in,
    scoped, expiring), with every release re-check. Otherwise the holder re-presents.
  - The relier verifies Bank A's signature and the lineage continuity before applying.
- **Sequence numbers order everything.** A dependent applies a lineage position at most once and never
  backwards. A newer propagation supersedes an unacknowledged older one.
- **Each hop is its own issuer's change.** A relier applies an update as its own block version, under its own
  policy, and propagation never traverses beyond one hop.

## Consequences

- **Positive:**
  - updates reach exactly the institutions entitled to them, durably and idempotently;
  - every question about who relies on what, who is current and who is stale is answerable by the relier
    and by audited platform operations;
  - history stays intact.
- **Negative:**
  - more state machines and tables;
  - issuer blindness means Bank A cannot see its reach, by design (OD-9);
  - holder opt-in means some dependents need a re-presentation to get an update.
- **Neutral:** Phase 1B delivery is pull; push with retries arrives with Phase 2 webhooks without changing
  the state machines.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Update the credential in place and let reliers re-read it | Mutates signed bytes; breaks verification history ([ADR-015](ADR-015-immutable-historical-credentials.md)) |
| Broadcast changes to every connected institution | Discloses to institutions with no relationship or consent; correlation across banks |
| Push the new claim values in the notice | Values leave custody without an authorised, re-checked delivery |
| Let the issuer track its dependents | Tells Bank A who else banks the customer (C7, [ADR-021](ADR-021-relier-owned-presentation-derived-links.md)) |
| Order by timestamps | Clock skew and concurrent writers make timestamps unsafe as an order; sequences are assigned under lock |
