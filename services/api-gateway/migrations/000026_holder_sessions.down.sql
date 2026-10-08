BEGIN;

ALTER TABLE credential_transfer_sessions ALTER CONSTRAINT credential_transfer_sessions_request_code_id_fkey NOT DEFERRABLE;

ALTER TABLE credential_transfer_sessions DROP COLUMN IF EXISTS holder_session_id, DROP COLUMN IF EXISTS holder_verified_at;
DROP TABLE IF EXISTS holder_sessions;
DROP FUNCTION IF EXISTS ukyc_holder_sessions_guard();

COMMIT;
