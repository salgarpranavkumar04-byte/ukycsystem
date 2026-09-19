BEGIN;

DROP TABLE IF EXISTS registry_checkpoints;
DROP FUNCTION IF EXISTS ukyc_registry_checkpoints_admissible();
DROP TABLE IF EXISTS registry_entries;
DROP FUNCTION IF EXISTS ukyc_registry_entries_admissible();

COMMIT;
