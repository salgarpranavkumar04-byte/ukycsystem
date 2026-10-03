BEGIN;
ALTER TABLE signing_keys DROP CONSTRAINT signing_keys_delay_only_on_emergency;
ALTER TABLE signing_keys DROP COLUMN emergency_delay;
COMMIT;
