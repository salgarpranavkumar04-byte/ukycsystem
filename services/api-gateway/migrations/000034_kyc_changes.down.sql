BEGIN;

DROP TABLE IF EXISTS dependent_states;
DROP TABLE IF EXISTS change_notifications;
DROP TABLE IF EXISTS propagation_dependents;
DROP TABLE IF EXISTS change_propagations;
DROP TABLE IF EXISTS kyc_change_credentials;
DROP TABLE IF EXISTS kyc_changes;

DROP TRIGGER IF EXISTS trg_credentials_lineage_is_ordered ON credentials;
DROP FUNCTION IF EXISTS ukyc_credential_lineage_is_ordered();
ALTER TABLE credentials DROP CONSTRAINT IF EXISTS credentials_lineage_seq_unique;
ALTER TABLE credentials DROP COLUMN IF EXISTS lineage_seq;

COMMIT;
