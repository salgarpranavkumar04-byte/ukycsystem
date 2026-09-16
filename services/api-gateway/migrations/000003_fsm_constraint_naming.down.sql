BEGIN;

ALTER TABLE institutions RENAME CONSTRAINT institutions_state_known TO institutions_state_check;

COMMIT;
