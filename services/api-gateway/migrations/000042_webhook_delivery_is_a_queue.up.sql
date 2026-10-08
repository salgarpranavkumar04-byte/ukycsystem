-- A webhook delivery is work-queue machinery, not an aggregate.
--
-- The parity check reads `<table>_<column>_known` as a constraint generated
-- from a registered state machine, and refused these tables. It was right to
-- ask, and the two answers differ:
--
--   * An **endpoint's** life is an institution's own configuration decision —
--     registered, then disabled, with a reason — and somebody will need to
--     account for it. That is an aggregate, so it keeps its generated
--     constraint and gains a machine driven through the applier.
--
--   * A **delivery** is attempts, backoff and a dead letter: the same shape as
--     the `outbox` table, which has no machine and no such constraint. Giving
--     it one would mean an event and an audit record per retry, which is noise
--     about the platform's own plumbing rather than a fact about an
--     institution.
--
-- So the delivery's constraint is renamed to say what it is.

BEGIN;

ALTER TABLE webhook_deliveries
    DROP CONSTRAINT webhook_deliveries_state_known;
ALTER TABLE webhook_deliveries
    ADD CONSTRAINT webhook_deliveries_state_is_one_of
        CHECK (state IN ('PENDING', 'DELIVERED', 'DEAD_LETTERED'));

COMMIT;
