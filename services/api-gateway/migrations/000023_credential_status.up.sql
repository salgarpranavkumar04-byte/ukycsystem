-- Credential status and list publication (Phase 1B, Sprint 1.5 batch 5).
--
-- Design references:
--   docs/phase-1/02-identity-blocks-and-reliance-graph.md §7.4 (block cascades)
--   docs/phase-1/08-consent-authorization-revocation.md §25.2 (status lists)

BEGIN;

-- The block suspension that suspended a credential. A block's reinstatement
-- restores only what its own suspension suspended; a credential the issuer
-- suspended for another reason stays suspended.
ALTER TABLE credentials ADD COLUMN suspension_id uuid;
ALTER TABLE credentials ADD CONSTRAINT credentials_suspension_only_when_suspended
    CHECK (suspension_id IS NULL OR state = 'SUSPENDED');

-- A list whose publication failed — its institution has no ACTIVE
-- status_signing key, or its agent refused — waits before the next attempt,
-- rather than failing on every tick.
ALTER TABLE status_lists ADD COLUMN publish_after timestamptz NOT NULL DEFAULT now();

CREATE INDEX status_lists_due ON status_lists (publish_after);

COMMIT;
