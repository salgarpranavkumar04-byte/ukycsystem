# ADR-017: No Premature Blockchain

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** Phase 5 evaluation unchanged
- **Related:** [06 §21](../06-signatures-trust-registry-keys.md#21-public-key-trust-registry), `docs/identity-gateway-tech-stack.md` §10

## Context

Trust registries and audit logs invite blockchain proposals. With one deployment and simulated
institutions, a permissioned ledger adds node operations, MSP/PKI and consensus overhead without
independent operators to justify it.

## Decision

- Phase 1 uses a PostgreSQL append-only hash chain with root-certified signatures and tenant-acknowledged checkpoints for the trust registry, and per-tenant hash-chained audit.
- No blockchain, Hyperledger Fabric, Kafka or ledger service is introduced.
- The Phase 5 ledger decision is unchanged and made with real institution counts and governance requirements.

## Consequences

- **Positive:** tamper evidence without new infrastructure.
- **Negative:** a single operator can still rewrite unacknowledged history (detectable after checkpoint export only).
- **Neutral:** checkpoint export is a natural anchoring point for any future ledger.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Hyperledger Fabric now | No independent operators; operational burden (tech stack §10) |
| Public blockchain anchoring | Unnecessary in Phase 1; metadata leakage considerations |
