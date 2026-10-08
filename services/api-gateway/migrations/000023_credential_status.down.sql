BEGIN;

DROP INDEX IF EXISTS status_lists_due;
ALTER TABLE status_lists DROP COLUMN IF EXISTS publish_after;
ALTER TABLE credentials DROP CONSTRAINT IF EXISTS credentials_suspension_only_when_suspended;
ALTER TABLE credentials DROP COLUMN IF EXISTS suspension_id;

COMMIT;
