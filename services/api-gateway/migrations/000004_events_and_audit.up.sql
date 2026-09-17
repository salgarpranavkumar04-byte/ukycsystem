-- Domain events and the per-tenant audit chain.
--
-- Design references:
--   docs/phase-1/11-events-audit-data-model-cache.md §31 (events), §32 (audit)
--   docs/phase-1/10-state-machines.md §30.0 (kernel rules)
--
-- Both tables are append-only: the runtime role may INSERT and SELECT, and
-- triggers refuse UPDATE, DELETE and TRUNCATE even for the schema owner.

BEGIN;

-- ---------------------------------------------------------------- events

CREATE TABLE domain_events (
    event_id             uuid PRIMARY KEY,
    tenant_id            uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id       uuid,
    aggregate_type       text        NOT NULL,
    aggregate_id         uuid        NOT NULL,
    -- The aggregate's version *after* the transition, so an event stream can be
    -- replayed in order without consulting the aggregate.
    aggregate_version    integer     NOT NULL CHECK (aggregate_version > 0),
    event_type           text        NOT NULL,
    event_schema_version integer     NOT NULL DEFAULT 1 CHECK (event_schema_version > 0),
    -- The command that caused this event. Unique per aggregate, which is what
    -- makes a replayed command a no-op instead of a second state change.
    causation_id         text        NOT NULL,
    correlation_id       text,
    request_id           text,
    actor_type           text        NOT NULL,
    actor_id             text        NOT NULL,
    -- Payload carries identifiers, enums, reason codes and versions only.
    -- Claim values, names, biometrics and similarity scores never appear here;
    -- scripts/lint-pii.py guards the schemas that describe it.
    payload              jsonb       NOT NULL DEFAULT '{}'::jsonb,
    -- Keyed, not a bare hash: a plain digest of a low-entropy payload can be
    -- brute-forced back to its contents.
    payload_hmac         bytea       NOT NULL,
    hmac_key_version     integer     NOT NULL CHECK (hmac_key_version > 0),
    occurred_at          timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT domain_events_command_unique UNIQUE (aggregate_id, causation_id)
);

CREATE INDEX domain_events_aggregate ON domain_events (aggregate_id, aggregate_version);
CREATE INDEX domain_events_tenant_time ON domain_events (tenant_id, occurred_at);

COMMENT ON CONSTRAINT domain_events_command_unique ON domain_events IS
  'Command idempotency: replaying a command produces the original outcome rather than a second transition.';

-- ---------------------------------------------------------------- audit

-- The moving head of each tenant's hash chain. Mutable by design: it is a
-- pointer, not history. Locking this row is what serialises appends within a
-- tenant and gives each record a gapless sequence number.
CREATE TABLE audit_chain_heads (
    tenant_id  uuid PRIMARY KEY REFERENCES tenants (tenant_id),
    seq        bigint      NOT NULL DEFAULT 0 CHECK (seq >= 0),
    head_hash  bytea       NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE audit_chain_heads IS
  'Per-tenant chain pointer. Lock in ascending tenant_id order when a transaction touches more than one tenant, to avoid deadlock.';

CREATE TABLE audit_records (
    tenant_id          uuid        NOT NULL REFERENCES tenants (tenant_id),
    seq                bigint      NOT NULL CHECK (seq > 0),
    audit_id           uuid        NOT NULL UNIQUE,
    -- Null for reads, denials and decrypt records, which have no domain event.
    event_id           uuid        REFERENCES domain_events (event_id),
    audit_type         text        NOT NULL,
    actor_type         text        NOT NULL,
    actor_id           text        NOT NULL,
    target_type        text,
    target_id          text,
    outcome            text        NOT NULL CHECK (outcome IN ('SUCCESS', 'DENIED', 'FAILED')),
    reason_codes       text[]      NOT NULL DEFAULT '{}',
    policy_version     text,
    -- Every version that fed the outcome, so an old decision can be explained
    -- with the artefacts that produced it (§32.2).
    model_versions     text[]      NOT NULL DEFAULT '{}',
    thresholds_version text,
    request_id         text,
    correlation_id     text,
    -- The payload itself is never stored here, only a keyed digest of it.
    payload_hmac       bytea       NOT NULL,
    audit_key_version  integer     NOT NULL CHECK (audit_key_version > 0),
    -- record_hash of seq - 1, or the genesis value for seq 1.
    prev_hash          bytea       NOT NULL,
    record_hash        bytea       NOT NULL,
    occurred_at        timestamptz NOT NULL DEFAULT now(),

    PRIMARY KEY (tenant_id, seq)
);

CREATE INDEX audit_records_type ON audit_records (tenant_id, audit_type, occurred_at);
CREATE INDEX audit_records_event ON audit_records (event_id) WHERE event_id IS NOT NULL;

COMMENT ON COLUMN audit_records.record_hash IS
  'SHA-256 over prev_hash, seq and the record core. The chain covers the HMAC output, so anyone holding the rows can verify integrity without the HMAC key.';

-- ---------------------------------------------------------------- privileges

SELECT ukyc_make_append_only('domain_events');
SELECT ukyc_make_append_only('audit_records');

-- The head is a pointer and must be updatable; it is not history.
GRANT SELECT, INSERT, UPDATE ON audit_chain_heads TO ukyc_app;
REVOKE DELETE ON audit_chain_heads FROM ukyc_app;

CREATE TRIGGER trg_audit_chain_heads_updated_at
    BEFORE UPDATE ON audit_chain_heads
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

-- Audit export reads records and heads, nothing else.
GRANT SELECT ON audit_records TO ukyc_audit_reader;
GRANT SELECT ON audit_chain_heads TO ukyc_audit_reader;

COMMIT;
