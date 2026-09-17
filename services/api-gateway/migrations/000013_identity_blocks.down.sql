BEGIN;

ALTER TABLE verification_sessions DROP CONSTRAINT IF EXISTS verification_sessions_block_fk;
-- The blocks sessions point at are about to be dropped; leave no dangling ids
-- for the foreign key to trip over when this migration is applied again.
UPDATE verification_sessions SET block_id = NULL WHERE block_id IS NOT NULL;
DROP TABLE IF EXISTS identity_block_versions;
DROP TABLE IF EXISTS identity_blocks;
DROP FUNCTION IF EXISTS ukyc_identity_blocks_version_exists();
DROP FUNCTION IF EXISTS ukyc_identity_block_versions_admissible();
DROP FUNCTION IF EXISTS ukyc_identity_blocks_identity_immutable();

COMMIT;
