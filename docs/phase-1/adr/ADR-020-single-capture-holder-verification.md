# ADR-020: Single-Capture Holder Verification Bound to Consent

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1B; device-key binding Phase 2; injection detection Phase 3–4
- **Related:** [04 §17](../04-credential-and-presentation.md#17-transfer-time-liveness), [04 §18](../04-credential-and-presentation.md#18-holder-matching), [08 §23.4](../08-consent-authorization-revocation.md#234-capture-and-binding)

## Context

Separate liveness and holder-match calls allow a live Person B to pass liveness while a photo of Person A
passes the match ([00 C1](../00-baseline-critique.md#a-critical-findings)). Consent recorded by a relying
party can be forged ([00 C5](../00-baseline-critique.md#a-critical-findings)).

## Decision

- The platform issues a single-use **challenge** (server nonce, on-screen visual code, active sequence, response window) that embeds the digest of the captured consent artefact.
- One **capture** is evaluated for liveness. Only on liveness PASS is the same capture matched 1:1 against the issuer-held reference.
- The provider must assert `same_frames_as_liveness`, `single_face_throughout` and `face_track_id`. Both evidence records share `capture_id` and `challenge_id`.
- Consent moves `CAPTURED → GRANTED` in the same transaction as `HOLDER_VERIFIED`. Duplicate capture digests are rejected.
- Relying parties receive result classes only. Attempt caps and lineage throttles apply.

## Consequences

- **Positive:** closes split capture; consent cannot be granted without a live, matching holder; no biometric oracle.
- **Negative:** stronger provider requirements (engine changes E6, E7); holder friction.
- **Neutral:** injection-attack detection is still absent in Phase 1 (TH-05), so there is no real use.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Separate captures per assertion | Split-capture attack |
| Merge liveness and match into one boolean | Loses distinct failure semantics ([ADR-007](ADR-007-separate-liveness-and-holder-match.md)) |
| Relying-party-rendered consent with holder confirmation | RP controls the text; binding meaningless |
