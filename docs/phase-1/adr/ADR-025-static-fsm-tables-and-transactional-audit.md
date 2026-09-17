# ADR-025: Static FSM Tables with Transactional Events, Audit and Outbox

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1A
- **Related:** [10 §30.0](../10-state-machines.md#300-kernel-rules-and-legend), [11 §31–32](../11-events-audit-data-model-cache.md#31-event-model)

## Context

The baseline requires every legal transition to succeed, every illegal one to fail, concurrency safety,
idempotent duplicates, and PII-free audit, but defines no mechanism ([00 M2, M3](../00-baseline-critique.md#c-medium-findings)).
Transition tables stored as runtime configuration would be mutable security logic.

## Decision

- Transition tables are static Go data with guard functions, compiled into the binary. DB `CHECK` constraints and diagrams are generated from them.
- `Apply` uses optimistic concurrency (`WHERE version = $v`), command-id dedupe, and writes state, domain event, audit record and outbox row in **one transaction**.
- Per-tenant hash-chained audit over HMAC payloads, with signed checkpoints acknowledged by institutions. Chain heads are locked in ascending tenant order; cross-aggregate locks follow a fixed order.
- Provider and signer I/O never happens inside transactions (outbox workers with leases).
- Append-only tables are enforced with DB roles and triggers.

## Consequences

- **Positive:** exhaustive generated tests; no lost updates; audit cannot diverge from state; tamper evidence.
- **Negative:** write amplification per transition; lock contention on a tenant chain head under load (R-19).
- **Neutral:** Valkey Streams or a broker can later consume the outbox without changing the kernel.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Transitions in database rows | Runtime-mutable security logic |
| Asynchronous audit writer | Audit could diverge from committed state |
| Event sourcing framework | Additional complexity without need |
