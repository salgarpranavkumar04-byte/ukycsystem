# ADR-028: Institutions Hold KYC Data and Credentials; uKYC Holds Anchors and Metadata

- **Status:** Accepted (2026-10-08), product-owner decisions 2–3 in [Phase 2B](../README.md)
- **Phase:** 2B, steps 2–7, 12–13
- **Supersedes in part:** Phase 1's hosted-custody model (ADR-001's single deployment holding simulated institutions' data)
- **Related:** [plan §5–10, §15–16](../../target-architecture/02-migration-plan.md)

## Context

uKYC stores every institution's raw documents, claims, biometric templates and signed credentials,
encrypted per institution but under platform-operated keys (audit verdict: "currently a different
design"). The product owner's target is that institutions hold their own KYC data.

## Decision

- Each custody-bearing row carries `custody_mode`: `PLATFORM_LEGACY` (today's behaviour, kept readable) or
  `INSTITUTION`. In institution mode the database refuses claim values, raw material and credential bytes
  (CHECK constraints).
- Storage goes through interfaces — `InstitutionDocumentStore`, `InstitutionCaptureStore`,
  `InstitutionCredentialStore`, `InstitutionClaimsSource` — with an in-memory mock, an HTTP adapter to an
  institution node, and a platform-legacy adapter. The domain never touches a filesystem or bucket.
- `/ovd-sources` still pulls from the government source; the document is verified in memory and handed to
  the institution's store. uKYC keeps metadata, `source_document_digest` and a reference.
- Credentials are pushed, with their openings, to the issuer's store; uKYC keeps digest, receipt, status,
  lineage and metadata.
- Mock institutions are one binary, `cmd/institution-node`, run once per institution with its own
  database, storage and keys.

## Consequences

- uKYC still processes personal data briefly (intake, issuance) but stores none of it in institution mode.
- Reuse depends on the issuing institution's store being available (plan OD-5).
- Legacy data moves only through a verified export, and is crypto-shredded only after it (plan §19).
