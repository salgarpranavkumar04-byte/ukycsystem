-- Phase 2B step 12: an operator asks for an institution's legacy records to be
-- moved into its node; uKYC's core, which holds the legacy data keys, does it
-- on its sweep. The request names a grace period; nothing is destroyed.
BEGIN;
ALTER TABLE institution_runtimes
    ADD COLUMN legacy_migration_requested_at timestamptz,
    ADD COLUMN legacy_migration_grace interval,
    ADD CONSTRAINT institution_runtimes_migration_has_grace CHECK (
        (legacy_migration_requested_at IS NULL) = (legacy_migration_grace IS NULL));
COMMIT;
