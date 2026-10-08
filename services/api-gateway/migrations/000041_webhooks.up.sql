-- Outbound webhooks (P2.3).
--
-- Phase 1 made every notice a pull: a relier polls `GET /api/v1/notices` and
-- `GET /api/v1/change-notifications`. That is safe and slow — a bank learns
-- its customer's identity changed whenever it next happens to look.
--
-- The rule that shapes these tables: **a webhook carries no personal data and
-- no reason code.** It says only that there is something to collect, and the
-- thing itself is fetched over the authenticated API. A signed envelope that
-- leaked what a notice deliberately does not would undo §8.4, and an endpoint
-- URL is a place a secret should never be.

BEGIN;

CREATE TABLE webhook_endpoints (
    endpoint_id    uuid PRIMARY KEY,
    tenant_id      uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id uuid        NOT NULL REFERENCES institutions (institution_id),
    url            text        NOT NULL,
    -- The events this endpoint wants. An empty set is not "all": an endpoint
    -- that asked for nothing is sent nothing, because the alternative is a
    -- mis-configuration that quietly becomes a firehose.
    event_types    text[]      NOT NULL,
    state          text        NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    disabled_at    timestamptz,
    disabled_reason text,
    version        integer     NOT NULL DEFAULT 1,
    updated_at     timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT webhook_endpoints_state_known CHECK (state IN ('ACTIVE', 'DISABLED')),
    -- https only. A webhook is an authenticated statement from the platform;
    -- over plain HTTP it is a statement anyone on the path can read and replay.
    CONSTRAINT webhook_endpoints_https CHECK (url LIKE 'https://%'),
    CONSTRAINT webhook_endpoints_wants_something CHECK (cardinality(event_types) > 0),
    CONSTRAINT webhook_endpoints_disabled_has_reason
        CHECK ((state = 'DISABLED') = (disabled_at IS NOT NULL)
               AND (disabled_at IS NULL OR disabled_reason IS NOT NULL))
);

-- One endpoint per institution and URL: registering the same URL twice would
-- double every notification.
CREATE UNIQUE INDEX webhook_endpoints_unique ON webhook_endpoints (institution_id, url);
CREATE INDEX webhook_endpoints_active ON webhook_endpoints (tenant_id) WHERE state = 'ACTIVE';

CREATE TABLE webhook_deliveries (
    delivery_id    uuid PRIMARY KEY,
    tenant_id      uuid        NOT NULL REFERENCES tenants (tenant_id),
    endpoint_id    uuid        NOT NULL REFERENCES webhook_endpoints (endpoint_id),
    event_type     text        NOT NULL,
    -- The event this came from, so a redelivered outbox message writes one
    -- delivery rather than two.
    source_event_id uuid       NOT NULL REFERENCES domain_events (event_id),
    -- The signed body, exactly as it will be sent and re-sent. A retry must be
    -- byte-identical or its signature and its nonce stop meaning anything.
    body           bytea       NOT NULL,
    signature      bytea       NOT NULL,
    nonce          text        NOT NULL,
    state          text        NOT NULL,
    attempts       integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_status     integer,
    last_error      text,
    delivered_at    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    version         integer     NOT NULL DEFAULT 1,
    updated_at      timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT webhook_deliveries_state_known
        CHECK (state IN ('PENDING', 'DELIVERED', 'DEAD_LETTERED')),
    CONSTRAINT webhook_deliveries_delivered_has_time
        CHECK ((state = 'DELIVERED') = (delivered_at IS NOT NULL))
);

-- One delivery per endpoint and source event: the outbox may redeliver, and a
-- customer's bank should not hear the same thing twice because of it.
CREATE UNIQUE INDEX webhook_deliveries_once
    ON webhook_deliveries (endpoint_id, source_event_id);
CREATE INDEX webhook_deliveries_due
    ON webhook_deliveries (next_attempt_at) WHERE state = 'PENDING';

CREATE TRIGGER trg_webhook_endpoints_updated_at BEFORE UPDATE ON webhook_endpoints
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();
CREATE TRIGGER trg_webhook_deliveries_updated_at BEFORE UPDATE ON webhook_deliveries
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

-- No DELETE: what was sent to an institution, and what could not be, is part of
-- how an incident is reconstructed.
GRANT SELECT, INSERT, UPDATE ON webhook_endpoints, webhook_deliveries TO ukyc_app;
REVOKE DELETE ON webhook_endpoints, webhook_deliveries FROM ukyc_app;

COMMIT;
