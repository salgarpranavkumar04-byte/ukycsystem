BEGIN;
ALTER TABLE webhook_deliveries
    DROP CONSTRAINT webhook_deliveries_state_is_one_of;
ALTER TABLE webhook_deliveries
    ADD CONSTRAINT webhook_deliveries_state_known
        CHECK (state IN ('PENDING', 'DELIVERED', 'DEAD_LETTERED'));
COMMIT;
