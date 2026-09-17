BEGIN;

DROP TABLE IF EXISTS outbox_consumer_progress;
DROP TABLE IF EXISTS outbox_dead_letters;
DROP TABLE IF EXISTS outbox;

COMMIT;
