# ADR-022: PortableCredential Separate from IssuerCredentialRecord

- **Status:** Accepted (2026-09-16; proposed 2026-09-15). Open decision OD-2 asks the product owner to confirm.
- **Phase impact:** 1B
- **Related:** [04 §14.1–14.2](../04-credential-and-presentation.md#141-two-records-one-credential), [ADR-016](ADR-016-no-implicit-global-score.md)

## Context

The Master Prompt lists score, tier, decision, reason codes, subject reference and identity-block
reference among credential fields "as appropriate". Putting all of them in the artefact a relier receives
creates a global score, correlators and inference risk.

## Decision

- The **IssuerCredentialRecord** is internal to the issuer and append-only. It holds subject reference, block id/version, session, ScoreResult, Decision, score, tier, reason codes, OVD and evidence references.
- The **PortableCredential** is signed and immutable. It carries:
  - `credential_id` and lineage
  - validity
  - per-claim assurance, methods and verification times, with salted commitments
  - verification summary (result classes and provider classes)
  - holder-binding method metadata
  - provenance versions
  - salted document and evidence commitments
  - status-list reference
  - plus, in the envelope, signature and receipt.
- A PortableCredential exists only for a VERIFIED decision, so `decision` is implied.

## Consequences

- **Positive:** minimal disclosure; no global score; fewer correlators.
- **Negative:** reliers get less issuer context; the mapping from prompt fields must be documented (done in [04 §14.2](../04-credential-and-presentation.md#142-portablecredential-v1)).
- **Neutral:** issuer auditability is unchanged.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Single credential with all fields | Global score and correlators |
| Encrypt score inside credential for selected reliers | Complexity; still a portable risk label |
