# ADR-023: Per-Claim Salted Commitments and Keyed Audit Hashes

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1A (library), 1B (credentials)
- **Related:** [04 §14.3](../04-credential-and-presentation.md#143-salted-commitments), [11 §32.2](../11-events-audit-data-model-cache.md#322-audit-record)

## Context

Plain hashes of low-entropy fields (PAN, DOB, names) can be brute-forced. A single per-credential salt
exposes every claim once one claim is disclosed. Issuer-keyed HMAC commitments cannot be verified by
reliers ([00 H1](../00-baseline-critique.md#b-high-findings)).

## Decision

- Claim commitments: `SHA-256("ukyc-claim-v1" ‖ 0x00 ‖ salt_i ‖ JCS([name_i, value_i]))` with a fresh 128-bit salt per claim per credential. Disclosure reveals `{name, value, salt}` for authorised claims only, so reliers recompute and compare.
- Document and evidence commitments use the same salted construction with distinct domain tags.
- Salts and values are stored encrypted (C5) by the issuer.
- Audit and event payload digests use HMAC-SHA-256 with versioned keys. Hash chains cover the HMAC outputs.
- Institution-scoped lookup indexes use HMAC with institution keys. They are internal only, never commitments.

## Consequences

- **Positive:** dictionary resistance; selective verifiability per claim; chains verifiable without keys.
- **Negative:** salt storage and key management for HMACs.
- **Neutral:** compatible in spirit with selective-disclosure formats (no compatibility claim).

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Plain SHA-256 commitments | Dictionary attacks |
| Issuer HMAC commitments | Not verifiable by reliers |
| BBS+ / ZK proofs | Premature (Phase 5 evaluation) |
