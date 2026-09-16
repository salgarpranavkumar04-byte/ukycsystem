# ADR-009: Public-Key Trust Registry with Co-Signatures, Checkpoints and Log Positions

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1B; quorum governance and external anchoring Phase 5
- **Related:** [06 §21](../06-signatures-trust-registry-keys.md#21-public-key-trust-registry), [ADR-019](ADR-019-issuance-receipts-and-signed-status-lists.md)

## Context

A registry of hashed entries with an undefined "trust root" lets whoever controls the platform register
keys under any institution. Wall-clock "historical verification" trusts signer-asserted timestamps
([00 C3, C4](../00-baseline-critique.md#a-critical-findings)).

## Decision

- An append-only log with gapless `log_seq` and hash chain, signed per entry by a root-certified `registry_ops` key. The root public key is pinned in configuration; the root private key is offline.
- Key registration requires proof of possession, an `institution_admin` co-signature, a continuity signature when rotating, and governance approval. Institutions are alerted on registrations under their id.
- Signed checkpoints every 100 entries or 60 s; verifiers reject snapshots that do not extend their last accepted checkpoint.
- Key records carry purpose, environment, lifecycle log positions, `revocation_reason` and `compromised_since_log_seq`.
- Issuance receipts and status-list publications are entries in the same log, so security ordering is by `log_seq`.
- Rotation-delay enforcement and quorum governance are modelled now and enforced later.

## Consequences

- **Positive:** rogue registration and history rewrites become detectable; compromise windows are decidable.
- **Negative:** bootstrap trust in governance at institution onboarding (R-TR1); operational complexity (trust signer, `trustctl`).
- **Neutral:** a PostgreSQL hash chain is not the Phase 5 ledger decision.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Plain key table | No tamper evidence; no ordering |
| X.509 PKI with CA hierarchy | Heavier; revocation and CT-style ordering still needed |
| Blockchain | Premature ([ADR-017](ADR-017-no-premature-blockchain.md)) |
