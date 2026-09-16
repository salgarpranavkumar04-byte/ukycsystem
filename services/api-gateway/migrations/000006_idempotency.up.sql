-- Idempotency-Key records.
--
-- Design references:
--   docs/phase-1/12-api-contract.md §34.1 (Idempotency), §34.5 (error codes)
--   docs/phase-1/11-events-audit-data-model-cache.md §35.1 (PostgreSQL is the
--   authority; Valkey never holds idempotency state)
--
-- The kernel already makes a *command* idempotent through
-- domain_events(aggregate_id, causation_id). This table is the HTTP-level
-- counterpart: it answers "have I seen this request before, and what did I
-- reply", including for requests that never reached an aggregate.

BEGIN;

CREATE TABLE idempotency_keys (
    tenant_id       uuid        NOT NULL REFERENCES tenants (tenant_id),
    principal_id    uuid        NOT NULL REFERENCES api_principals (principal_id),
    -- The route template, not the concrete path: two different resources under
    -- one route are still two different requests because the body differs.
    route           text        NOT NULL,
    idempotency_key text        NOT NULL,

    -- Digest of the request the key was first used with. A second request with
    -- the same key and a different body is a client bug, not a retry, and is
    -- refused rather than served the first request's answer.
    request_hash    bytea       NOT NULL,

    -- IN_PROGRESS is claimed before the work starts, so a concurrent duplicate
    -- is told to retry instead of running the same mutation twice.
    state           text        NOT NULL CHECK (state IN ('IN_PROGRESS', 'COMPLETED')),

    response_status integer     CHECK (response_status BETWEEN 100 AND 599),
    response_body   bytea,

    created_at      timestamptz NOT NULL DEFAULT now(),
    completed_at    timestamptz,
    -- Retention, not correctness: a key older than this is forgotten, and a
    -- client retrying after that long gets a fresh execution.
    expires_at      timestamptz NOT NULL,

    PRIMARY KEY (tenant_id, principal_id, route, idempotency_key),

    -- A completed record without its response could not answer a replay.
    CONSTRAINT idempotency_keys_completed_has_response CHECK (
        state <> 'COMPLETED' OR (response_status IS NOT NULL AND completed_at IS NOT NULL)
    )
);

-- The sweeper's index.
CREATE INDEX idempotency_keys_expiry ON idempotency_keys (expires_at);

COMMENT ON TABLE idempotency_keys IS
  'HTTP request replay records, scoped to (tenant, principal, route) per §34.1. Never cached in Valkey: a cache miss would silently re-execute a mutation.';

-- Records are rewritten once, from IN_PROGRESS to COMPLETED, and deleted when
-- they expire, so this is an ordinary mutable table rather than an append-only
-- one. DELETE is granted deliberately: the table holds no history, and losing a
-- row means a later retry executes afresh, which is what expiry already means.
GRANT SELECT, INSERT, UPDATE, DELETE ON idempotency_keys TO ukyc_app;

COMMIT;
