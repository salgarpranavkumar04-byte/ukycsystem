BEGIN;
ALTER TABLE credential_transfer_sessions
    DROP CONSTRAINT credential_transfer_sessions_device_verified,
    DROP CONSTRAINT credential_transfer_sessions_device_proof_whole,
    DROP COLUMN device_asserted_at,
    DROP COLUMN device_binding,
    DROP COLUMN device_user_verified,
    DROP COLUMN device_key_id;
COMMIT;
