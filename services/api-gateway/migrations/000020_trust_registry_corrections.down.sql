BEGIN;

ALTER TABLE signing_keys DROP COLUMN IF EXISTS last_entry_hash, DROP COLUMN IF EXISTS emergency_path;
ALTER TABLE signing_keys DROP CONSTRAINT IF EXISTS signing_keys_purpose_allowed;
-- NOT VALID: rotated admin keys may exist by now, and a down migration must
-- not fail on them. The narrower check then holds for new rows only.
ALTER TABLE signing_keys ADD CONSTRAINT signing_keys_purpose_check
    CHECK (purpose IN ('credential_signing', 'status_signing')) NOT VALID;
DROP INDEX IF EXISTS institutions_admin_public_key_unique;

COMMIT;
