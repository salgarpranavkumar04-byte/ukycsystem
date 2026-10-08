BEGIN;
ALTER TABLE institution_runtimes DROP COLUMN legacy_migration_requested_at, DROP COLUMN legacy_migration_grace;
COMMIT;
