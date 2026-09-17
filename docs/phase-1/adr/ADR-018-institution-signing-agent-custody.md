# ADR-018: Institution Signing Agent Custody

- **Status:** Accepted (2026-09-16; proposed 2026-09-15). Custody option selected by the product owner during planning.
- **Phase impact:** 1B; OpenBao/HSM-backed agents Phase 2; institution-operated agents Phase 5
- **Related:** [06 §20.3](../06-signatures-trust-registry-keys.md#203-institution-signing-agent), [01 §5.3](../01-overview-scope-principles.md#53-trust-statement)

## Context

In a single deployment hosting all institutions, "Bank A signs" is only meaningful if Bank A's private key
is not simply a platform-held secret usable by any core code path ([00 C3](../00-baseline-critique.md#a-critical-findings)).
Options considered in planning: a separate signing agent, a bank-held key via callback, or a core-hosted dev keyring.

## Decision

- Each institution has its own **signing-agent** process (`services/signing-agent`, one container per institution) with its own secrets mount. The core never loads institution signing keys.
- The agent signs only allowed contexts for each key purpose, for its own institution id and current active key, over schema-valid payloads. It requires job and request identifiers, rate-limits, and keeps an append-only hash-chained signing log.
- Daily reconciliation of signing logs against issuance receipts is a key-compromise indicator.
- The same binary in `trust` mode holds platform registry-ops, trust-log and presentation-binding keys (never institution keys). The root key stays offline in `trustctl`.
- Keys carry an `environment` tag; agents refuse cross-environment use.

## Consequences

- **Positive:** a clear custody boundary; the interface matches future HSM/OpenBao and bank-operated agents; oracle abuse is detectable.
- **Negative:** extra processes and mTLS configuration; an operator with host access can still use an agent (accepted Phase 1 trust, R-08, R-21).
- **Neutral:** institution-held issuance approval is deferred (OD-17).

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Bank-held keys via callback in Phase 1 | More realistic but more moving parts; the agent interface preserves the path to it |
| Core-hosted dev keyring | Platform could sign as any bank through any code path |
