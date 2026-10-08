BEGIN;
DROP TABLE reuse_requests;
DROP INDEX identity_blocks_anchor;
ALTER TABLE identity_blocks DROP COLUMN anchor_id;
DROP TABLE anchor_resolution_keys;
DROP TABLE identity_anchors;
COMMIT;
