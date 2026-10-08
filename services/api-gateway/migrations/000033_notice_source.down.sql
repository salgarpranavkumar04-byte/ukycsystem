BEGIN;

ALTER TABLE institution_notices DROP CONSTRAINT institution_notices_once;
ALTER TABLE institution_notices ADD CONSTRAINT institution_notices_once
    UNIQUE (tenant_id, notice_type, subject_id, created_at);
ALTER TABLE institution_notices DROP COLUMN source_event_id;

COMMIT;
