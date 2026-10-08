-- KYC change propagation (docs/phase-1/18-kyc-change-propagation.md §B.3).
--
-- Three records, because the flow has three owners. The issuer's change, in the
-- issuer's tenant, ends when the successor exists. The platform's propagation,
-- in the platform's tenant, starts there — the issuer never sees who relied on
-- what changed. And one notification per dependent, which is the relier's copy
-- of the news and the record of what it did about it.
--
-- Nothing here rewrites anything. A change adds a block version, a credential
-- and events; every earlier record says exactly what it said before.

BEGIN;

-- A credential's position in its lineage. Ordering is by this number and never
-- by a timestamp: a clock that drifts must not be able to reorder what
-- succeeded what (§A.2 rule 3).
ALTER TABLE credentials ADD COLUMN lineage_seq integer CHECK (lineage_seq > 0);

-- Credentials issued before this column existed are numbered from what they
-- already record: a credential that supersedes nothing is the first of its
-- lineage, and each successor is one place after the credential it names. The
-- chain is the source, not the issuance time — the same rule the trigger below
-- enforces from here on.
WITH RECURSIVE chain AS (
    SELECT credential_id, 1 AS seq FROM credentials WHERE supersedes IS NULL
    UNION ALL
    SELECT c.credential_id, chain.seq + 1
      FROM credentials c JOIN chain ON c.supersedes = chain.credential_id
)
UPDATE credentials SET lineage_seq = chain.seq FROM chain WHERE credentials.credential_id = chain.credential_id;

ALTER TABLE credentials ALTER COLUMN lineage_seq SET NOT NULL;
ALTER TABLE credentials ALTER COLUMN lineage_seq SET DEFAULT 1;
ALTER TABLE credentials ADD CONSTRAINT credentials_lineage_seq_unique UNIQUE (lineage_id, lineage_seq);

-- A successor names its predecessor and sits exactly one place after it; a
-- first credential names none and sits at 1. A skipped or reused position is
-- refused here rather than noticed later.
CREATE OR REPLACE FUNCTION ukyc_credential_lineage_is_ordered()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    predecessor_seq integer;
    predecessor_lineage uuid;
BEGIN
    IF NEW.supersedes IS NULL THEN
        IF NEW.lineage_seq <> 1 THEN
            RAISE EXCEPTION 'a credential that supersedes nothing is the first of its lineage, not %', NEW.lineage_seq
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    SELECT lineage_seq, lineage_id INTO predecessor_seq, predecessor_lineage
      FROM credentials WHERE credential_id = NEW.supersedes;
    IF predecessor_lineage IS DISTINCT FROM NEW.lineage_id THEN
        RAISE EXCEPTION 'a successor stays in its predecessor''s lineage'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.lineage_seq <> predecessor_seq + 1 THEN
        RAISE EXCEPTION 'a successor is one place after its predecessor (% after %), not %',
            predecessor_seq + 1, predecessor_seq, NEW.lineage_seq
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_credentials_lineage_is_ordered BEFORE INSERT ON credentials
    FOR EACH ROW EXECUTE FUNCTION ukyc_credential_lineage_is_ordered();

-- ------------------------------------------------------------ the issuer's

-- One change: what was asked, what it touched, and where it got to. The claim
-- names are names, never values.
CREATE TABLE kyc_changes (
    change_id          uuid PRIMARY KEY,
    tenant_id          uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id     uuid        NOT NULL REFERENCES institutions (institution_id),
    block_id           uuid        NOT NULL REFERENCES identity_blocks (block_id),
    -- change_seq orders the changes of one block, and nothing else does.
    change_seq         integer     NOT NULL CHECK (change_seq > 0),
    source             text        NOT NULL CHECK (source IN (
                           'CUSTOMER_REQUEST', 'CDD_REFRESH_DIFFERENCE', 'SOURCE_REVOKED',
                           'DUPLICATE_ROUTED_BY_REVIEWER', 'UPSTREAM_CREDENTIAL_UPDATE')),
    change_type        text        NOT NULL CHECK (change_type ~ '^[A-Z][A-Z0-9_]*$'),
    requested_claims   text[]      NOT NULL CHECK (cardinality(requested_claims) > 0),
    -- What the change produced, filled in as it goes.
    session_id         uuid        REFERENCES verification_sessions (session_id),
    block_version_no   integer     CHECK (block_version_no > 0),
    changed_claims     text[]      NOT NULL DEFAULT '{}',
    material_change    boolean     NOT NULL DEFAULT false,
    state              text        NOT NULL,
    reason_code        text        CHECK (reason_code IS NULL OR reason_code ~ '^[A-Z][A-Z0-9_]*$'),
    version            integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    created_by         text        NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT kyc_changes_seq_unique UNIQUE (block_id, change_seq),
    -- A session belongs to one change, and a change to one session.
    CONSTRAINT kyc_changes_session_unique UNIQUE (session_id)
);
ALTER TABLE kyc_changes ADD CONSTRAINT kyc_changes_state_known CHECK (state IN (
    'CHANGE_DETECTED', 'CHANGE_VALIDATION_PENDING', 'CHANGE_REJECTED', 'REVERIFICATION_PENDING',
    'REVERIFICATION_FAILED', 'REVERIFICATION_COMPLETED', 'IDENTITY_BLOCK_VERSION_CREATED',
    'NO_REISSUANCE_REQUIRED', 'CREDENTIAL_REISSUANCE_PENDING', 'CREDENTIAL_REISSUANCE_FAILED',
    'NEW_CREDENTIAL_ISSUED'));

-- One open change per block (§C.1, T-KC-16): two changes to one customer at
-- once would race to append a version, and the second would be deciding on what
-- the first had not yet recorded.
CREATE UNIQUE INDEX kyc_changes_one_open_per_block ON kyc_changes (block_id)
    WHERE state NOT IN ('CHANGE_REJECTED', 'REVERIFICATION_FAILED', 'NO_REISSUANCE_REQUIRED',
                        'NEW_CREDENTIAL_ISSUED');
CREATE INDEX kyc_changes_by_block ON kyc_changes (block_id, change_seq);

-- The credentials a change re-issued: one row per lineage it touched.
CREATE TABLE kyc_change_credentials (
    change_id     uuid        NOT NULL REFERENCES kyc_changes (change_id),
    lineage_id    uuid        NOT NULL,
    predecessor   uuid        NOT NULL REFERENCES credentials (credential_id),
    successor     uuid        REFERENCES credentials (credential_id),
    issuance_job_id uuid      REFERENCES issuance_jobs (issuance_job_id),
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (change_id, lineage_id)
);

-- ------------------------------------------------------------ the platform's

-- One propagation per source event: what changed, for which lineage, and how
-- far the news has got. In the platform's tenant, because resolving a lineage
-- to the institutions that relied on it is the platform's job alone (§A.2).
CREATE TABLE change_propagations (
    propagation_id   uuid PRIMARY KEY,
    tenant_id        uuid        NOT NULL REFERENCES tenants (tenant_id),
    -- The event this propagation came from. One per event, so a redelivered
    -- message starts nothing new.
    source_event_id  uuid        NOT NULL UNIQUE REFERENCES domain_events (event_id),
    class            text        NOT NULL CHECK (class IN ('REISSUED', 'REVOCATION', 'SUSPENSION', 'REINSTATEMENT')),
    issuer_institution_id uuid   NOT NULL REFERENCES institutions (institution_id),
    lineage_id       uuid        NOT NULL,
    propagation_seq  integer     NOT NULL CHECK (propagation_seq > 0),
    from_lineage_seq integer     CHECK (from_lineage_seq > 0),
    to_lineage_seq   integer     CHECK (to_lineage_seq > 0),
    material_change  boolean     NOT NULL DEFAULT false,
    changed_claims   text[]      NOT NULL DEFAULT '{}',
    ack_due_at       timestamptz,
    state            text        NOT NULL,
    version          integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT change_propagations_seq_unique UNIQUE (lineage_id, propagation_seq)
);
ALTER TABLE change_propagations ADD CONSTRAINT change_propagations_state_known CHECK (state IN (
    'IMPACT_ANALYSIS', 'DEPENDENCY_RESOLUTION_FAILED', 'DEPENDENCIES_IDENTIFIED', 'NOTIFICATION_PENDING',
    'NOTIFICATION_FAILED', 'NOTIFICATIONS_DISPATCHED', 'ACKNOWLEDGEMENT_TRACKING', 'ACKNOWLEDGEMENT_TIMEOUT',
    'PROPAGATION_COMPLETED'));
CREATE INDEX change_propagations_tracking ON change_propagations (ack_due_at)
    WHERE state = 'ACKNOWLEDGEMENT_TRACKING';

-- Every dependent the propagation considered, eligible or not, with the reason.
-- This is the table that answers "who was not told, and why" — which is a
-- question an auditor will ask and a system that only records the eligible
-- cannot answer.
CREATE TABLE propagation_dependents (
    propagation_id uuid        NOT NULL REFERENCES change_propagations (propagation_id),
    link_id        uuid        NOT NULL REFERENCES reliance_links (link_id),
    relier_tenant_id uuid      NOT NULL REFERENCES tenants (tenant_id),
    eligible       boolean     NOT NULL,
    reason_code    text        CHECK (reason_code IS NULL OR reason_code ~ '^[A-Z][A-Z0-9_]*$'),
    considered_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (propagation_id, link_id),
    CONSTRAINT propagation_dependents_ineligible_has_reason CHECK (eligible OR reason_code IS NOT NULL)
);
SELECT ukyc_make_append_only('propagation_dependents');

-- One dependent's copy of the news, and the record of what it did about it.
CREATE TABLE change_notifications (
    notification_id  uuid PRIMARY KEY,
    tenant_id        uuid        NOT NULL REFERENCES tenants (tenant_id),
    propagation_id   uuid        NOT NULL REFERENCES change_propagations (propagation_id),
    link_id          uuid        NOT NULL REFERENCES reliance_links (link_id),
    -- The relier's own tenant and institution: where the notice is read.
    relier_tenant_id uuid        NOT NULL REFERENCES tenants (tenant_id),
    relier_institution_id uuid   NOT NULL REFERENCES institutions (institution_id),
    class            text        NOT NULL CHECK (class IN ('REISSUED', 'REVOCATION', 'SUSPENSION', 'REINSTATEMENT')),
    from_lineage_seq integer     CHECK (from_lineage_seq > 0),
    to_lineage_seq   integer     CHECK (to_lineage_seq > 0),
    predecessor_status text      NOT NULL,
    -- Names only, and only those this relier was disclosed (§G.2).
    changed_claims_in_scope text[] NOT NULL DEFAULT '{}',
    successor_retrievable boolean NOT NULL DEFAULT false,
    ack_due_at       timestamptz,
    attempts         integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    available_at     timestamptz NOT NULL DEFAULT now(),
    -- What the relier said, once it said it.
    outcome          text        CHECK (outcome IS NULL OR outcome IN (
                         'APPLIED', 'SUPERSEDED_LOCALLY', 'STOPPED_RELIANCE', 'DECLINED_BY_POLICY',
                         'REJECTED_INVALID')),
    acknowledged_at  timestamptz,
    acknowledged_by  text,
    state            text        NOT NULL,
    version          integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),

    -- One notification per dependent per propagation.
    CONSTRAINT change_notifications_once UNIQUE (propagation_id, link_id),
    CONSTRAINT change_notifications_acknowledged_together CHECK (
        (acknowledged_at IS NULL) = (outcome IS NULL) AND (acknowledged_at IS NULL) = (acknowledged_by IS NULL))
);
ALTER TABLE change_notifications ADD CONSTRAINT change_notifications_state_known CHECK (state IN (
    'PENDING', 'RETRY_PENDING', 'DISPATCHED', 'DELIVERED', 'ACKNOWLEDGED', 'EXPIRED', 'FAILED', 'SUPERSEDED'));
CREATE INDEX change_notifications_inbox ON change_notifications (relier_tenant_id, created_at);
CREATE INDEX change_notifications_due ON change_notifications (ack_due_at)
    WHERE state IN ('DISPATCHED', 'DELIVERED');
CREATE INDEX change_notifications_pending ON change_notifications (available_at)
    WHERE state IN ('PENDING', 'RETRY_PENDING');

-- ------------------------------------------------------------ the relier's

-- What a relier has applied, per link. The sequence number is the whole point:
-- an acknowledgement that arrives late and out of order must not be able to
-- move a dependent backwards (§C.1 rule 2).
CREATE TABLE dependent_states (
    link_id                 uuid PRIMARY KEY REFERENCES reliance_links (link_id),
    tenant_id               uuid        NOT NULL REFERENCES tenants (tenant_id),
    applied_lineage_seq     integer     NOT NULL CHECK (applied_lineage_seq > 0),
    applied_credential_digest bytea     CHECK (applied_credential_digest IS NULL OR length(applied_credential_digest) = 32),
    last_notification_id    uuid        REFERENCES change_notifications (notification_id),
    applied_at              timestamptz NOT NULL DEFAULT now(),
    updated_at              timestamptz NOT NULL DEFAULT now()
);

CREATE TRIGGER trg_kyc_changes_updated_at BEFORE UPDATE ON kyc_changes
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();
CREATE TRIGGER trg_change_propagations_updated_at BEFORE UPDATE ON change_propagations
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();
CREATE TRIGGER trg_change_notifications_updated_at BEFORE UPDATE ON change_notifications
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();
CREATE TRIGGER trg_dependent_states_updated_at BEFORE UPDATE ON dependent_states
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

GRANT SELECT, INSERT, UPDATE ON kyc_changes, kyc_change_credentials, change_propagations,
    change_notifications, dependent_states TO ukyc_app;
REVOKE DELETE ON kyc_changes, kyc_change_credentials, change_propagations, change_notifications,
    dependent_states FROM ukyc_app;

COMMIT;
