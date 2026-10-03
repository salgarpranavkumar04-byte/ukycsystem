-- Pushing a sealed package to a relier (P2.2).
--
-- A push is attempts, backoff and a dead letter — the same shape as `outbox`
-- and `webhook_deliveries`, neither of which has a state machine. Giving one to
-- a push would write a domain event and an audit record per retry: noise about
-- the platform's plumbing rather than a fact about an institution. Its state
-- constraint is named `_is_one_of` to say exactly that.
--
-- A push never moves the delivery's own state machine. The delivery stays
-- AVAILABLE whether a push succeeds, fails or is dead-lettered, so pull keeps
-- working in every case — "push is an optimisation, never the only path" is
-- then a property of the schema rather than a rule somebody has to respect.
BEGIN;

CREATE TABLE delivery_pushes (
    push_id        uuid PRIMARY KEY,
    tenant_id      uuid NOT NULL REFERENCES tenants (tenant_id),
    -- One push per delivery. A delivery is pushed once, however many attempts
    -- that takes.
    delivery_id    uuid NOT NULL UNIQUE REFERENCES deliveries (delivery_id),
    -- The relier, and the endpoint it registered to be sent packages.
    institution_id uuid NOT NULL REFERENCES institutions (institution_id),
    endpoint_id    uuid NOT NULL REFERENCES webhook_endpoints (endpoint_id),

    -- The sealed package, built once and re-sent unchanged.
    --
    -- Sealing opens the claims, which is an audited decryption. Re-sealing on
    -- every attempt would make one delivery look like six unwraps in the audit
    -- log that exists precisely to make unwraps countable. It is safe at rest:
    -- it is encrypted to the relier's key, which the platform does not hold.
    package          bytea,
    recipient_key_id text,
    sealed_at        timestamptz,

    state           text        NOT NULL,
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_status     integer,
    last_error      text,
    delivered_at    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    version         integer     NOT NULL DEFAULT 1,
    updated_at      timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT delivery_pushes_state_is_one_of
        CHECK (state IN ('PENDING', 'DELIVERED', 'DEAD_LETTERED')),
    CONSTRAINT delivery_pushes_delivered_has_time
        CHECK ((state = 'DELIVERED') = (delivered_at IS NOT NULL)),
    -- A package, the key it was sealed to, and when: all three or none.
    CONSTRAINT delivery_pushes_sealed_together
        CHECK (num_nonnulls(package, recipient_key_id, sealed_at) IN (0, 3)),
    -- Nothing is reported delivered that was never sealed.
    CONSTRAINT delivery_pushes_delivered_was_sealed
        CHECK (state <> 'DELIVERED' OR package IS NOT NULL)
);

CREATE INDEX delivery_pushes_due ON delivery_pushes (next_attempt_at) WHERE state = 'PENDING';

CREATE TRIGGER trg_delivery_pushes_updated_at BEFORE UPDATE ON delivery_pushes
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

-- No DELETE: what was sent to an institution, and what could not be, is part of
-- how an incident is reconstructed.
GRANT SELECT, INSERT, UPDATE ON delivery_pushes TO ukyc_app;
REVOKE DELETE ON delivery_pushes FROM ukyc_app;

COMMIT;
