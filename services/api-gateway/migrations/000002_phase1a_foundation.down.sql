-- Reverses 000002_phase1a_foundation.up.sql.
--
-- Down migrations exist so the pipeline is provably reversible in development.
-- They are not a production rollback strategy: dropping these tables destroys
-- data, so a real rollback restores from backup instead.

BEGIN;

DROP TABLE IF EXISTS api_principals;
DROP TABLE IF EXISTS institutions;
DROP TABLE IF EXISTS tenants;

DROP FUNCTION IF EXISTS ukyc_make_append_only(regclass);
DROP FUNCTION IF EXISTS ukyc_reject_mutation();
DROP FUNCTION IF EXISTS ukyc_set_updated_at();

-- Restore the Phase 0 placeholder so 000001 remains the schema this migration
-- was applied on top of.
CREATE TABLE IF NOT EXISTS schema_migrations_placeholder (
    id SERIAL PRIMARY KEY
);

COMMIT;
