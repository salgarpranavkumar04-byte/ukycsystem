BEGIN;

DROP TABLE IF EXISTS registry_nonces;
ALTER TABLE institutions DROP CONSTRAINT IF EXISTS institutions_registry_fields_together;
ALTER TABLE institutions
    DROP COLUMN IF EXISTS admin_public_key,
    DROP COLUMN IF EXISTS admin_key_id,
    DROP COLUMN IF EXISTS last_log_seq,
    DROP COLUMN IF EXISTS registered_log_seq,
    DROP COLUMN IF EXISTS registry_id;

COMMIT;
