BEGIN;

COMMENT ON COLUMN identity_blocks.lookup_index IS NULL;
ALTER TABLE identity_blocks DROP CONSTRAINT identity_blocks_discarded_has_no_index;

COMMIT;
