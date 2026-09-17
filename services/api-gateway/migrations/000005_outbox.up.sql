-- Transactional outbox.
--
-- Design references:
--   docs/phase-1/11-events-audit-data-model-cache.md §31.3
--   docs/phase-1/10-state-machines.md §30.0 rule 7 (no I/O inside a transaction)
--
-- Phase 1 has no broker. Asynchronous work is queued here in the same
-- transaction as the domain event that caused it, so a message can never
-- describe a state change that was rolled back, and a committed state change
-- can never lose its message.

BEGIN;

CREATE TABLE outbox (
    -- Monotonic, not a UUID: workers claim in insertion order, and a bigint
    -- index scan is what makes the due query cheap.
    outbox_id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id        uuid        NOT NULL REFERENCES domain_events (event_id),
    tenant_id       uuid        NOT NULL REFERENCES tenants (tenant_id),
    topic           text        NOT NULL,

    attempts        integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    available_at    timestamptz NOT NULL DEFAULT now(),
    -- A lease, not a lock: a worker that dies leaves a row that becomes
    -- claimable again once the lease expires, with no operator intervention.
    locked_until    timestamptz,
    locked_by       text,
    last_error      text,
    published_at    timestamptz,
    dead_lettered_at timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),

    -- One message per event per topic. This is what makes enqueueing safe
    -- under command replay: the second attempt collides instead of queueing
    -- the same work twice.
    CONSTRAINT outbox_event_topic_unique UNIQUE (event_id, topic)
);

-- The claim query's index. Partial, because published and dead-lettered rows
-- are the overwhelming majority in a healthy system and are never claimed.
CREATE INDEX outbox_due ON outbox (available_at, outbox_id)
    WHERE published_at IS NULL AND dead_lettered_at IS NULL;

COMMENT ON COLUMN outbox.attempts IS
  'Incremented when the row is claimed, not when it fails, so a worker that dies mid-handler still burns an attempt and a poison message cannot be retried forever.';

-- Messages that exhausted their attempts. Separate and append-only: a later
-- purge of delivered outbox rows must not be able to erase the record that
-- something was never delivered.
CREATE TABLE outbox_dead_letters (
    outbox_id        bigint PRIMARY KEY,
    event_id         uuid        NOT NULL,
    tenant_id        uuid        NOT NULL REFERENCES tenants (tenant_id),
    topic            text        NOT NULL,
    attempts         integer     NOT NULL,
    last_error       text,
    dead_lettered_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX outbox_dead_letters_tenant ON outbox_dead_letters (tenant_id, dead_lettered_at);

-- What each consumer has already processed. Delivery is at-least-once, so a
-- handler can be called twice for one event; this is how the second call
-- becomes a no-op instead of a duplicate side effect (§31.3).
CREATE TABLE outbox_consumer_progress (
    consumer     text        NOT NULL,
    event_id     uuid        NOT NULL REFERENCES domain_events (event_id),
    tenant_id    uuid        NOT NULL REFERENCES tenants (tenant_id),
    topic        text        NOT NULL,
    processed_at timestamptz NOT NULL DEFAULT now(),

    PRIMARY KEY (consumer, event_id, topic)
);

-- ---------------------------------------------------------------- privileges

-- The outbox itself is a work queue, not history: the runtime role must be able
-- to claim rows, record attempts and mark them published.
GRANT SELECT, INSERT, UPDATE ON outbox TO ukyc_app;
REVOKE DELETE ON outbox FROM ukyc_app;

SELECT ukyc_make_append_only('outbox_dead_letters');
SELECT ukyc_make_append_only('outbox_consumer_progress');

GRANT SELECT ON outbox, outbox_dead_letters TO ukyc_audit_reader;

COMMIT;
