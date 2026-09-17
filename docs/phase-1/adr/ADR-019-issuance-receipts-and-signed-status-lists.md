# ADR-019: Issuance Transparency Receipts and Issuer-Signed Status Lists

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1B
- **Related:** [06 §21.2](../06-signatures-trust-registry-keys.md#212-registry-structure), [08 §25.2](../08-consent-authorization-revocation.md#252-credential-status-mechanism)

## Context

Historical verification after key compromise cannot rely on signer-asserted `signed_at`
([00 C4](../00-baseline-critique.md#a-critical-findings)). Revocation must be verifiable by the relier
without trusting issuer-internal rows, and without telling the issuer which credential is being checked
([00 H4](../00-baseline-critique.md#b-high-findings)).

## Decision

- **Receipts.**
  - Before a credential exists, the trust signer verifies Bank A's signature and appends `CREDENTIAL_LOGGED{credential_digest, issuer, key_id}` to the trust log, returning a receipt signed by a root-certified `trust_log` key.
  - The receipt is embedded in the credential envelope, and verifiers require it.
  - Key validity and compromise windows are evaluated by `receipt.log_seq` against key lifecycle log positions: before `compromised_since` → VALID; within the window → SUSPECT; after revocation → INVALID.
- **Status lists.**
  - Issuer `status_signing` keys sign 2-bit bitstring lists of at least 131,072 entries with random indices.
  - Lists are published within 5 minutes of changes and at least every 15 minutes, and anchored as registry entries.
  - They are fetched whole. A freshness bound turns staleness into UNKNOWN.
- Receipts attest ordering only. They are never issuer signatures and never assert claim truth.

## Consequences

- **Positive:** backdated forgeries with a stolen key fail without a receipt; compromise impact is decidable; status is issuer-attested and privacy-preserving.
- **Negative:** trust-signer availability becomes an issuance dependency; publication cadence bounds propagation.
- **Neutral:** the receipt log reveals issuance volume per issuer to participants (no subject data).

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Timestamp authority (RFC 3161) only | Orders time but not relative to registry key events |
| Per-credential status endpoint | Reveals which credential is checked to the issuer or platform |
| OCSP-like signed responses per credential | Same leakage; more signing load |
