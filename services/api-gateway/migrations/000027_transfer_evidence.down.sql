BEGIN;

ALTER TABLE credential_transfer_sessions
    DROP CONSTRAINT IF EXISTS credential_transfer_sessions_authenticity_fk,
    DROP CONSTRAINT IF EXISTS credential_transfer_sessions_validity_fk;
DROP INDEX IF EXISTS evidence_transfer;
DELETE FROM evidence_status_events WHERE evidence_id IN (SELECT evidence_id FROM evidence WHERE transfer_session_id IS NOT NULL);
DELETE FROM evidence WHERE transfer_session_id IS NOT NULL;
ALTER TABLE evidence DROP CONSTRAINT IF EXISTS evidence_one_owner, DROP COLUMN IF EXISTS transfer_session_id;
ALTER TABLE evidence ALTER COLUMN session_id SET NOT NULL;

COMMIT;
