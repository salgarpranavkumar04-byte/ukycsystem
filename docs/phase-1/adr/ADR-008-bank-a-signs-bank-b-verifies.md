# ADR-008: Bank A Signs; Bank B Verifies with Bank A's Registered Public Key

- **Status:** Accepted (2026-09-16; proposed 2026-09-15). Non-negotiable per the Master Prompt.
- **Phase impact:** 1B; custody hardening Phase 2; institution-operated agents Phase 5
- **Related:** [06 §20](../06-signatures-trust-registry-keys.md#20-bank-signature-architecture), [ADR-009](ADR-009-public-key-trust-registry.md), [ADR-018](ADR-018-institution-signing-agent-custody.md)

## Context

The issuer must be the authority for its credential. Replacing issuer signatures with a platform-wide
key, or trusting a public key embedded in the credential, would make "Bank A vouches" untrue.

## Decision

- Bank A's `credential_signing` private key signs a domain-separated, strictly canonical JCS signing object with Ed25519. The header (issuer, `key_id`, `alg`) is inside the signed bytes.
- Bank B's isolated verifier resolves issuer + `key_id` in the trust registry, takes `alg` from the registry, verifies the signature, and evaluates the key's validity at the credential's receipt log position.
- No platform key ever signs credentials or status lists. Platform keys sign only registry entries, checkpoints, issuance receipts, audit checkpoints and (Phase 1 only) presentation receipts, none of which asserts claim truth or issuer authorship.
- Public keys inside credentials are never trusted.

## Consequences

- **Positive:** issuer authenticity is verifiable by any relier holding the registry snapshot.
- **Negative:** requires key lifecycle, registry governance and custody design.
- **Neutral:** algorithm agility is via the registry.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Platform-wide credential signature | Violates non-negotiable; platform becomes issuer |
| JWS/COSE stack in Phase 1 | Adds dependency surface without need; can be added as an encoding later |
| Claiming W3C `eddsa-jcs-2022` compatibility | Would require the exact embedded-proof construction; not claimed |
