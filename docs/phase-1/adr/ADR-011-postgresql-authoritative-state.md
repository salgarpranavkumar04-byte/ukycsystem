# ADR-011: PostgreSQL Is Authoritative for Security-Relevant State

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1A onward
- **Related:** [11 §33](../11-events-audit-data-model-cache.md#33-database-model), [11 §35](../11-events-audit-data-model-cache.md#35-cache-valkey-and-redis-strategy)

## Context

Credential status, consent, revocation, key status, links, nonces and idempotency must survive restarts
and be transactionally consistent with state transitions. Caches are lossy and can be stale or poisoned.

## Decision

- PostgreSQL (18.x per the tech stack) holds all aggregate state, append-only histories, registry, audit chains, outbox, idempotency records, tokens, nonces and holder sessions.
- State change, domain event, audit record and outbox row commit in one transaction.
- Security-relevant reads (status pointer, consent, nonce and challenge use, key status, authorization) never come from a cache.
- Append-only tables are enforced by roles and triggers.

## Consequences

- **Positive:** a single consistent source of truth; replay-safe single-use artefacts.
- **Negative:** PostgreSQL is a critical dependency; write load includes audit chaining.
- **Neutral:** no NoSQL store is introduced (tech stack).

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Valkey for nonces, idempotency, consent (baseline suggestion) | Lost on restart → replay; stale authority |
| Event store as source of truth | Adds infrastructure; transactional outbox suffices |
