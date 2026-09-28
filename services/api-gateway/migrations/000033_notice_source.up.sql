-- A notice names the event it was derived from (02 §8.4, 11 §31).
--
-- The router consumes the issuer's outbox and writes notices into the reliers'
-- tenants. A message can be delivered again — a worker that wrote the notices
-- and then failed to mark the message done is doing its job — so the second
-- delivery must write nothing new. Deduplication keyed on the source event says
-- exactly that; the created_at the constraint used before made every redelivery
-- a new row.

BEGIN;

ALTER TABLE institution_notices ADD COLUMN source_event_id uuid REFERENCES domain_events (event_id);

ALTER TABLE institution_notices DROP CONSTRAINT institution_notices_once;
ALTER TABLE institution_notices ADD CONSTRAINT institution_notices_once
    UNIQUE (tenant_id, notice_type, subject_id, source_event_id);

COMMIT;
