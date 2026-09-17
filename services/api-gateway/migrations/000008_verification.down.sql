BEGIN;

DROP TABLE IF EXISTS evidence_status_events;
DROP TABLE IF EXISTS evidence;
DROP FUNCTION IF EXISTS ukyc_evidence_core_immutable();
DROP TABLE IF EXISTS verification_checks;
DROP TABLE IF EXISTS verification_sessions;

COMMIT;
