BEGIN;

DROP TABLE IF EXISTS audit_checkpoint_acknowledgments;
DROP TABLE IF EXISTS audit_checkpoints;
DROP FUNCTION IF EXISTS ukyc_audit_checkpoints_admissible();

COMMIT;
