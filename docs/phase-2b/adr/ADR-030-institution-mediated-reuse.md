# ADR-030: Reuse Is Institution-Driven; the Holder Channel Is Frozen

- **Status:** Accepted (2026-10-08), product-owner decisions 4–5 in [Phase 2B](../README.md)
- **Phase:** 2B, steps 9–11
- **Supersedes in part:** holder-mediated transfer (Phase 1B, P1.9–P1.11; P2.4 device keys)
- **Related:** [plan §12–14](../../target-architecture/02-migration-plan.md#12-reuse-flow)

## Context

Reuse runs through a platform-hosted holder channel: share codes, a holder session, consent on the
platform's page, and a capture matched against a template uKYC stores. The product decision is that there
is no holder app; the customer uses the relying institution's own app.

## Decision

- The relying institution captures consent in its app; the person's OTP at the government source proves
  control; the relier pulls the government-signed document and records its own short video.
- uKYC verifies the government signature, runs liveness and a 1:1 match of the video against the document
  photo in memory, resolves the anchor, and selects an eligible credential under the relier's policy.
- uKYC sends a signed release authorization to the issuer's store; the store returns the signed credential,
  receipt and only the authorized openings, HPKE-sealed to a one-time key of the relier's. uKYC relays it
  unread and signs a reuse receipt binding the request, credential digest, anchor commitment and consent.
- **The relier accepts only after verifying the government signature and the issuing institution's
  signature**, plus the registry receipt, the anchor attestation and the status list.
- Holder routes refuse new transfers (`410 GONE`) and stay readable for legacy consents and links; code and
  tables are kept for audit.

## Consequences

- Consent's legal basis changes (plan OD-9); TH-06, TH-08, TH-09 and TH-20 are re-walked.
- The issuing institution does not learn which relier asked.
