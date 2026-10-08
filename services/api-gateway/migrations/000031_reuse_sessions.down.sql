BEGIN;

ALTER TABLE identity_blocks DROP CONSTRAINT identity_blocks_origin_check;
ALTER TABLE identity_blocks ADD CONSTRAINT identity_blocks_origin_check CHECK (origin = 'DIRECT_ONBOARDING');

DROP INDEX IF EXISTS verification_sessions_one_reuse_per_transfer;
ALTER TABLE verification_sessions DROP CONSTRAINT IF EXISTS verification_sessions_reuse_names_a_transfer;
ALTER TABLE verification_sessions DROP CONSTRAINT IF EXISTS verification_sessions_transfer_fkey;

COMMIT;
