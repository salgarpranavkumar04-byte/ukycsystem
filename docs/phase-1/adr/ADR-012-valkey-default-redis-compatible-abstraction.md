# ADR-012: Valkey Default, Redis-Compatible Abstraction, Narrow Cache Role

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1A onward; Valkey Streams optional in Phase 3
- **Related:** [11 §35](../11-events-audit-data-model-cache.md#35-cache-valkey-and-redis-strategy)

## Context

The tech stack selects Valkey (BSD-3) over Redis for licensing reasons, with wire compatibility. The
baseline proposes cache roles for consent, links and idempotency that would make a cache
security-relevant ([00 H14](../00-baseline-critique.md#b-high-findings)).

## Decision

- Valkey is the default and Redis-compatible implementations are supported through `redis/go-redis`. Domain code depends on `CacheStore`, `RateLimiter` and a reserved `StreamStore`, never on a vendor name.
- The cache role is limited to **rate-limit counters** and **immutable, version-addressed material** (status-list bodies by version, registry entries by `log_seq`, public keys by `key_id`).
- `IdempotencyStore` and `SessionStore` are PostgreSQL-backed.
- Security-relevant rate limits fail closed when Valkey is unavailable.

## Consequences

- **Positive:** cache failure never compromises security; the vendor is swappable.
- **Negative:** fewer acceleration opportunities for hot status checks (acceptable at Phase 1 scale).
- **Neutral:** the engine's Redis frame buffer is removed from uKYC mode (engine change E17).

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Redis as default | Licence posture (tech stack §13) |
| No cache at all | Rate limiting still needs a shared counter |
