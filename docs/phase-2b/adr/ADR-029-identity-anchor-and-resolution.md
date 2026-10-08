# ADR-029: Identity Anchor Above Per-Institution Relationships

- **Status:** Accepted (2026-10-08), Phase 2B roadmap amendment
- **Phase:** 2B, steps 6 and 8 (pulled forward from Phase 5, without any ledger)
- **Related:** [plan §10–11](../../target-architecture/02-migration-plan.md#10-identity-block-redesign)

## Context

Each institution has its own identity block holding encrypted claims; no global person identifier exists.
Making `subject_reference` global would hand every institution a cross-institution linker.

## Decision

- A uKYC-internal `identity_anchors` table, with `anchor_resolution_keys` holding
  `HMAC(resolution key, government-verified identifier)`. Anchors never appear in an API response, notice,
  webhook or credential.
- `identity_blocks` stays the per-institution, pairwise relationship and gains `anchor_id`.
- A block version in institution mode holds no claim values: fingerprints, government document digests,
  evidence digests, references, and a `version_digest` over all of them — the anchor commitment, carried
  in credential v2 and so covered by the registry's credential digest.
- Resolution only from identifiers inside a government-signed document that passed verification. No fuzzy
  matching; merges only on such identifiers, and recorded.

## Consequences

- Institutions cannot link customers across each other; uKYC can, and this is documented as inherent to
  resolution.
- An `AnchorPublisher` seam leaves room for direct anchoring in the registry or a Phase 5 ledger.
