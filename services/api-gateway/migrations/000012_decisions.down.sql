BEGIN;

DROP TABLE IF EXISTS decisions;
DROP FUNCTION IF EXISTS ukyc_decisions_core_immutable();

COMMIT;
