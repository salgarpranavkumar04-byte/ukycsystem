# ADR-027: A Relier Can Verify the Government Signature Itself

- **Status:** Accepted (2026-10-08), product-owner decision 4 in [Phase 2B](../README.md)
- **Phase:** 2B, step 1
- **Related:** [plan §13](../../target-architecture/02-migration-plan.md#13-government--institution-signature-model), [audit §8–9](../../target-architecture/01-audit.md#8-credential-storage-and-relationships)

## Context

A source document is canonical JSON signed by its issuer (`ovd.SourceDocument`, verified under
`CtxSourceDocument`). But the credential's document commitment covers `material_digest_hmac` — an HMAC
under the platform's own key — and government issuer keys live only in `document_issuer_keys`, inserted
directly, never written to the registry. So a relier cannot check that the document behind a credential
was government-signed; it takes the issuer's word, and through it the platform's.

## Decision

- Every verified OVD records `source_document_digest = SHA-256(signed_bytes)` and the issuer `key_id`.
- Credential payload **v2** commits to each document as `Commit(salt, source_document_digest ‖ key_id)`,
  verifiable with no platform key. v1 credentials stay valid and verifiable.
- Government issuer keys are written to the trust registry through the existing
  `DOCUMENT_ISSUER_KEY_CHANGED` entry type, projected into `document_issuer_keys` and into the verifier's
  snapshot. The registry's schema and rules do not change.
- The verifier gains a source-document check: signature under a registry-known issuer key valid at the
  credential's position, and the credential's document commitment opening to that document's digest.

## Consequences

- A relier holding the government-signed document verifies the government root and the issuer's binding
  to it, both against the registry, without trusting uKYC.
- The government signature covers the whole document, so verifying it means seeing the whole document
  (plan OD-3).
