-- Signed audit chain checkpoints and their acknowledgments.
--
-- Design references:
--   docs/phase-1/10-state-machines.md §30.20
--   docs/phase-1/11-events-audit-data-model-cache.md §32.4
--
-- Both tables are append-only (§31). A checkpoint's ISSUED → ACKNOWLEDGED is
-- recorded as an acknowledgment row, and a record's CHECKPOINTED state is
-- derived from the latest checkpoint covering its sequence number — never by
-- updating a row that the chain's integrity depends on.

BEGIN;

CREATE TABLE audit_checkpoints (
    checkpoint_id     uuid PRIMARY KEY,
    tenant_id         uuid        NOT NULL REFERENCES tenants (tenant_id),
    checkpoint_seq    bigint      NOT NULL CHECK (checkpoint_seq > 0),
    -- The last record covered, and its hash: the head the signature commits to.
    last_seq          bigint      NOT NULL CHECK (last_seq > 0),
    head_hash         bytea       NOT NULL CHECK (length(head_hash) = 32),
    issued_at         timestamptz NOT NULL,

    -- The signed object exactly as signed, so a verifier checks these bytes
    -- rather than a re-serialisation of the columns.
    signed_bytes      bytea       NOT NULL,
    signature         bytea       NOT NULL CHECK (length(signature) = 64),
    signer_key_id     text        NOT NULL CHECK (signer_key_id <> ''),
    -- Recorded for convenience. The key is trusted because an institution
    -- pinned it (Phase 1A) or the registry certifies it (Phase 1B) — never
    -- because this column says so.
    signer_public_key bytea       NOT NULL CHECK (length(signer_public_key) = 32),

    CONSTRAINT audit_checkpoints_seq_unique UNIQUE (tenant_id, checkpoint_seq),
    CONSTRAINT audit_checkpoints_last_seq_unique UNIQUE (tenant_id, last_seq),
    CONSTRAINT audit_checkpoints_covers_a_record FOREIGN KEY (tenant_id, last_seq)
        REFERENCES audit_records (tenant_id, seq)
);

-- A checkpoint extends the one before it and states the chain as it is.
CREATE OR REPLACE FUNCTION ukyc_audit_checkpoints_admissible()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    prev_seq  bigint;
    prev_last bigint;
    actual    bytea;
BEGIN
    SELECT checkpoint_seq, last_seq INTO prev_seq, prev_last
      FROM audit_checkpoints WHERE tenant_id = NEW.tenant_id
     ORDER BY checkpoint_seq DESC LIMIT 1;
    IF NEW.checkpoint_seq <> coalesce(prev_seq, 0) + 1 THEN
        RAISE EXCEPTION 'checkpoint % for tenant % does not follow checkpoint %',
            NEW.checkpoint_seq, NEW.tenant_id, coalesce(prev_seq, 0)
            USING ERRCODE = 'check_violation', CONSTRAINT = 'audit_checkpoints_consecutive';
    END IF;
    IF NEW.last_seq <= coalesce(prev_last, 0) THEN
        RAISE EXCEPTION 'checkpoint % covers seq %, not beyond the previous checkpoint''s %',
            NEW.checkpoint_seq, NEW.last_seq, prev_last
            USING ERRCODE = 'check_violation', CONSTRAINT = 'audit_checkpoints_advance';
    END IF;
    SELECT record_hash INTO actual FROM audit_records WHERE tenant_id = NEW.tenant_id AND seq = NEW.last_seq;
    IF actual IS DISTINCT FROM NEW.head_hash THEN
        RAISE EXCEPTION 'checkpoint % head hash is not the hash of record %', NEW.checkpoint_seq, NEW.last_seq
            USING ERRCODE = 'check_violation', CONSTRAINT = 'audit_checkpoints_head_matches_chain';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_audit_checkpoints_admissible
    BEFORE INSERT ON audit_checkpoints
    FOR EACH ROW EXECUTE FUNCTION ukyc_audit_checkpoints_admissible();

SELECT ukyc_make_append_only('audit_checkpoints');

CREATE TABLE audit_checkpoint_acknowledgments (
    checkpoint_id    uuid        PRIMARY KEY REFERENCES audit_checkpoints (checkpoint_id),
    tenant_id        uuid        NOT NULL REFERENCES tenants (tenant_id),
    -- The institution principal that downloaded the checkpoint and stored it
    -- outside the platform.
    acknowledged_by  text        NOT NULL CHECK (acknowledged_by <> ''),
    acknowledged_at  timestamptz NOT NULL DEFAULT now()
);

SELECT ukyc_make_append_only('audit_checkpoint_acknowledgments');

GRANT SELECT ON audit_checkpoints, audit_checkpoint_acknowledgments TO ukyc_audit_reader;

COMMIT;
