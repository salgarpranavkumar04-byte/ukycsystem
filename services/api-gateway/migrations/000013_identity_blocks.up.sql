-- Identity Blocks and their versions.
--
-- Design references:
--   docs/phase-1/02-identity-blocks-and-reliance-graph.md §7
--   docs/phase-1/10-state-machines.md §30.9

BEGIN;

-- ---------------------------------------------------------------- blocks

CREATE TABLE identity_blocks (
    block_id                  uuid PRIMARY KEY,
    tenant_id                 uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id            uuid        NOT NULL REFERENCES institutions (institution_id),

    -- Random and institution-scoped. Never derived from a national identifier,
    -- so it cannot be recomputed by anyone who knows the customer.
    subject_reference         text        NOT NULL CHECK (subject_reference ~ '^subj_[0-9a-f]{32}$'),
    -- ONBOARDING_REUSE blocks arrive with Phase 1B.
    origin                    text        NOT NULL CHECK (origin IN ('DIRECT_ONBOARDING')),
    created_from_session_id   uuid        NOT NULL REFERENCES verification_sessions (session_id),

    state                     text        NOT NULL,
    version                   integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    current_version_no        integer     NOT NULL DEFAULT 0 CHECK (current_version_no >= 0),

    -- The institution's own duplicate-detection index: keyed per institution,
    -- so two institutions computing it over the same person get unrelated
    -- values. Not a cross-institution blind index (§7.2).
    lookup_index              bytea       CHECK (lookup_index IS NULL OR length(lookup_index) = 32),
    lookup_index_key_version  integer     CHECK (lookup_index_key_version IS NULL OR lookup_index_key_version > 0),

    cdd_due_at                timestamptz,
    -- Institution-internal. Never exported, never in a credential or link.
    cdd_risk_category         text        CHECK (cdd_risk_category IN ('LOW', 'MEDIUM', 'HIGH')),

    -- The suspension in force. Reinstatement reverses exactly what
    -- that suspension cascaded, and nothing suspended for another reason.
    suspension_id             uuid,
    lifecycle_reason          text        CHECK (lifecycle_reason ~ '^[A-Z][A-Z0-9_]*$'),

    closed_at                 timestamptz,
    revoked_at                timestamptz,
    archived_at               timestamptz,
    retention_until           timestamptz,
    purged_at                 timestamptz,

    created_at                timestamptz NOT NULL DEFAULT now(),
    updated_at                timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT identity_blocks_session_unique UNIQUE (created_from_session_id),
    CONSTRAINT identity_blocks_subject_unique UNIQUE (institution_id, subject_reference),
    CONSTRAINT identity_blocks_index_has_version CHECK ((lookup_index IS NULL) = (lookup_index_key_version IS NULL)),
    -- A block has claims exactly when it has ever been activated.
    CONSTRAINT identity_blocks_versioned_when_activated CHECK (
        (state IN ('PROVISIONAL', 'DISCARDED')) = (current_version_no = 0)
    ),
    CONSTRAINT identity_blocks_operational_is_indexed CHECK (
        state NOT IN ('ACTIVE', 'SUSPENDED', 'CLOSED', 'REVOKED', 'ARCHIVED')
        OR (lookup_index IS NOT NULL AND cdd_due_at IS NOT NULL AND cdd_risk_category IS NOT NULL)
    ),
    -- A purged block keeps no derivative of the person, keyed or not.
    CONSTRAINT identity_blocks_purged_has_no_index CHECK (state <> 'PURGED' OR lookup_index IS NULL),
    CONSTRAINT identity_blocks_suspended_names_suspension CHECK ((state = 'SUSPENDED') = (suspension_id IS NOT NULL)),
    CONSTRAINT identity_blocks_closed_has_time CHECK (state <> 'CLOSED' OR closed_at IS NOT NULL),
    CONSTRAINT identity_blocks_revoked_has_time CHECK (state <> 'REVOKED' OR revoked_at IS NOT NULL),
    CONSTRAINT identity_blocks_ended_has_retention CHECK (
        state NOT IN ('CLOSED', 'REVOKED', 'ARCHIVED', 'PURGED') OR retention_until IS NOT NULL
    ),
    CONSTRAINT identity_blocks_archived_has_time CHECK (state NOT IN ('ARCHIVED', 'PURGED') OR archived_at IS NOT NULL),
    CONSTRAINT identity_blocks_purged_has_time CHECK ((state = 'PURGED') = (purged_at IS NOT NULL))
);

ALTER TABLE identity_blocks ADD CONSTRAINT identity_blocks_state_known CHECK (state IN ('ACTIVE', 'ARCHIVED', 'CLOSED', 'DISCARDED', 'PROVISIONAL', 'PURGED', 'REVOKED', 'SUSPENDED'));

-- One block per person per institution (§30.9: a conflict routes the session to
-- manual review). Discarded blocks never carry an index; purged ones drop it.
CREATE UNIQUE INDEX identity_blocks_lookup_unique ON identity_blocks (institution_id, lookup_index)
    WHERE lookup_index IS NOT NULL;
CREATE INDEX identity_blocks_cdd_due ON identity_blocks (cdd_due_at) WHERE state = 'ACTIVE';
CREATE INDEX identity_blocks_retention ON identity_blocks (retention_until) WHERE state = 'ARCHIVED';

-- Ownership and provenance never change.
CREATE OR REPLACE FUNCTION ukyc_identity_blocks_identity_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF ROW(OLD.block_id, OLD.tenant_id, OLD.institution_id, OLD.subject_reference, OLD.origin,
           OLD.created_from_session_id, OLD.created_at)
       IS DISTINCT FROM
       ROW(NEW.block_id, NEW.tenant_id, NEW.institution_id, NEW.subject_reference, NEW.origin,
           NEW.created_from_session_id, NEW.created_at)
    THEN
        RAISE EXCEPTION 'identity block % cannot change owner or provenance', OLD.block_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- Versions are appended one at a time and never taken back.
    IF NEW.current_version_no NOT IN (OLD.current_version_no, OLD.current_version_no + 1) THEN
        RAISE EXCEPTION 'identity block % version pointer moved from % to %',
            OLD.block_id, OLD.current_version_no, NEW.current_version_no
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_identity_blocks_identity_immutable
    BEFORE UPDATE ON identity_blocks
    FOR EACH ROW EXECUTE FUNCTION ukyc_identity_blocks_identity_immutable();

-- A session's block, now that the table exists (000008 left the column bare).
ALTER TABLE verification_sessions
    ADD CONSTRAINT verification_sessions_block_fk FOREIGN KEY (block_id) REFERENCES identity_blocks (block_id);

-- ---------------------------------------------------------------- versions

CREATE TABLE identity_block_versions (
    block_id               uuid        NOT NULL REFERENCES identity_blocks (block_id),
    version_no             integer     NOT NULL CHECK (version_no > 0),
    tenant_id              uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id         uuid        NOT NULL REFERENCES institutions (institution_id),

    -- Claim values exist only inside this envelope, under the owner's pii key.
    claims_ct              bytea       NOT NULL,
    claims_dek_id          text        NOT NULL REFERENCES wrapped_deks (dek_id),
    claim_names            text[]      NOT NULL,
    claim_schema_version   text        NOT NULL CHECK (claim_schema_version <> ''),
    -- Keyed, institution-scoped fingerprints of each claim value, so a refresh
    -- can tell what changed without decrypting the previous version.
    claim_fingerprints     jsonb       NOT NULL CHECK (jsonb_typeof(claim_fingerprints) = 'object'),
    fingerprint_key_version integer    NOT NULL CHECK (fingerprint_key_version > 0),

    source_session_id      uuid        NOT NULL REFERENCES verification_sessions (session_id),
    source_decision_id     uuid        NOT NULL,
    ovd_record_ids         uuid[]      NOT NULL CHECK (cardinality(ovd_record_ids) > 0),
    evidence_ids           uuid[]      NOT NULL,

    material_change        boolean     NOT NULL,
    changed_claim_names    text[]      NOT NULL,

    created_at             timestamptz NOT NULL DEFAULT now(),

    PRIMARY KEY (block_id, version_no),
    -- A session produces at most one version of a block (§30.9 NAT).
    CONSTRAINT identity_block_versions_session_unique UNIQUE (block_id, source_session_id),
    -- The decision a version rests on belongs to the session that produced it.
    CONSTRAINT identity_block_versions_decision_same_session FOREIGN KEY (source_decision_id, source_session_id)
        REFERENCES decisions (decision_id, session_id),
    CONSTRAINT identity_block_versions_first_is_not_a_change CHECK (
        version_no > 1 OR (NOT material_change AND cardinality(changed_claim_names) = 0)
    ),
    CONSTRAINT identity_block_versions_material_names_a_claim CHECK (
        NOT material_change OR cardinality(changed_claim_names) > 0
    )
);

CREATE INDEX identity_block_versions_session ON identity_block_versions (source_session_id);

SELECT ukyc_make_append_only('identity_block_versions');

-- A version exists only on the strength of a standing VERIFIED decision, and
-- only as the next version of its block. Enforced here as well as in the
-- service: a block that holds claims no decision verified is the failure this
-- whole design exists to prevent.
CREATE OR REPLACE FUNCTION ukyc_identity_block_versions_admissible()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    d_outcome text;
    d_state   text;
    b_current integer;
    b_owner   uuid;
BEGIN
    SELECT outcome, state INTO d_outcome, d_state FROM decisions WHERE decision_id = NEW.source_decision_id;
    IF d_outcome IS DISTINCT FROM 'VERIFIED' OR d_state IS DISTINCT FROM 'FINAL' THEN
        RAISE EXCEPTION 'identity block version needs a standing VERIFIED decision; decision % is % %',
            NEW.source_decision_id, coalesce(d_state, 'missing'), coalesce(d_outcome, '')
            USING ERRCODE = 'check_violation', CONSTRAINT = 'identity_block_versions_verified_decision';
    END IF;

    SELECT current_version_no, institution_id INTO b_current, b_owner FROM identity_blocks WHERE block_id = NEW.block_id;
    IF NEW.version_no <> b_current THEN
        RAISE EXCEPTION 'identity block % is at version %; version % is not its current version',
            NEW.block_id, b_current, NEW.version_no
            USING ERRCODE = 'check_violation', CONSTRAINT = 'identity_block_versions_is_current';
    END IF;
    IF NEW.institution_id <> b_owner THEN
        RAISE EXCEPTION 'identity block % belongs to another institution', NEW.block_id
            USING ERRCODE = 'check_violation', CONSTRAINT = 'identity_block_versions_same_owner';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_identity_block_versions_admissible
    BEFORE INSERT ON identity_block_versions
    FOR EACH ROW EXECUTE FUNCTION ukyc_identity_block_versions_admissible();

-- And the converse, checked at commit: a block never points at a version that
-- was not written in the same transaction.
CREATE OR REPLACE FUNCTION ukyc_identity_blocks_version_exists()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.current_version_no > 0 AND NOT EXISTS (
        SELECT 1 FROM identity_block_versions
         WHERE block_id = NEW.block_id AND version_no = NEW.current_version_no
    ) THEN
        RAISE EXCEPTION 'identity block % points at version %, which does not exist',
            NEW.block_id, NEW.current_version_no
            USING ERRCODE = 'foreign_key_violation', CONSTRAINT = 'identity_blocks_current_version_exists';
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_identity_blocks_version_exists
    AFTER INSERT OR UPDATE OF current_version_no ON identity_blocks
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION ukyc_identity_blocks_version_exists();

-- ---------------------------------------------------------------- privileges

GRANT SELECT, INSERT, UPDATE ON identity_blocks TO ukyc_app;
REVOKE DELETE ON identity_blocks FROM ukyc_app;

COMMIT;
