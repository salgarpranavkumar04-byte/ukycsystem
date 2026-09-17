-- Creation idempotency.
--
-- domain_events_command_unique (aggregate_id, causation_id) makes a replayed
-- command a no-op — but only when the replay names the same aggregate. A
-- creation usually generates its aggregate id, so a replayed creation arrives
-- with a *new* id, matches nothing, and looks like a first attempt. It then
-- either creates a duplicate or collides on some unrelated natural key.
--
-- This closes that: a command creates at most one aggregate of a given type
-- within a tenant. aggregate_version = 1 identifies a creation, since every
-- later transition has a higher version.

BEGIN;

CREATE UNIQUE INDEX domain_events_creation_unique
    ON domain_events (tenant_id, aggregate_type, causation_id)
    WHERE aggregate_version = 1;

COMMENT ON INDEX domain_events_creation_unique IS
  'A command creates at most one aggregate of a type per tenant, so a replayed creation with a freshly generated id is recognised as a replay.';

COMMIT;
