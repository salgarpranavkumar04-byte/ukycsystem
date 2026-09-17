-- Verification sessions, checks and evidence.
--
-- Design references:
--   docs/phase-1/10-state-machines.md §30.4 (session), §30.5 (check), §30.6 (evidence)
--   docs/phase-1/03-verification-ovd-evidence.md §13.2 (evidence record)
--   docs/phase-1/11-events-audit-data-model-cache.md §33.3
--
-- The state CHECK constraints below are pasted from the output of
-- fsm.Binding.ConstraintDDL for each registered machine. The schema parity test
-- compares them with the Go tables on every run, so an edit to either side
-- without the other fails the build.

BEGIN;

-- ---------------------------------------------------------------- sessions

CREATE TABLE verification_sessions (
    session_id          uuid PRIMARY KEY,
    tenant_id           uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id      uuid        NOT NULL REFERENCES institutions (institution_id),

    session_type        text        NOT NULL CHECK (session_type IN ('ONBOARDING_FULL', 'ONBOARDING_REUSE')),
    subtype             text        NOT NULL,
    state               text        NOT NULL,
    version             integer     NOT NULL DEFAULT 1 CHECK (version > 0),

    -- Frozen at creation. A policy or plan change mid-flight must not alter what
    -- this session is judged against, or two identical customers onboarded an
    -- hour apart could get different answers for reasons neither can see.
    check_plan_version  text        NOT NULL,

    -- The Identity Block this session provisions or refreshes. The foreign key is
    -- added with the identity_blocks table in a later migration.
    block_id            uuid,
    -- Phase 1B: the delivered transfer a REUSE session consumes.
    transfer_session_id uuid,

    created_by          text        NOT NULL,
    expires_at          timestamptz NOT NULL,
    review_due_at       timestamptz,

    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),

    -- The subtype belongs to the type; a FULL session cannot claim a REUSE
    -- subtype and be routed down the wrong stage sequence.
    CONSTRAINT verification_sessions_subtype_matches_type CHECK (
        (session_type = 'ONBOARDING_FULL'  AND subtype IN ('INITIAL', 'CDD_REFRESH')) OR
        (session_type = 'ONBOARDING_REUSE' AND subtype IN ('CLAIMS', 'LINK_ONLY'))
    ),
    -- A review due date only means something while a review is open.
    CONSTRAINT verification_sessions_review_due_only_in_review CHECK (
        review_due_at IS NULL OR state IN ('MANUAL_REVIEW', 'VERIFIED', 'REJECTED', 'EXPIRED')
    )
);

ALTER TABLE verification_sessions ADD CONSTRAINT verification_sessions_state_known CHECK (state IN ('CANCELLED', 'CREATED', 'DECISION_MADE', 'DOCUMENT_PENDING', 'DOCUMENT_VERIFIED', 'EXPIRED', 'IDENTITY_PENDING', 'IDENTITY_VERIFIED', 'LIVENESS_PENDING', 'LIVENESS_VERIFIED', 'MANUAL_REVIEW', 'REJECTED', 'REUSE_EVIDENCE_PENDING', 'REUSE_EVIDENCE_VERIFIED', 'SCORING', 'VERIFIED'));

CREATE INDEX verification_sessions_tenant_state ON verification_sessions (tenant_id, state);
-- The expiry sweeper's index: only sessions that can still expire.
CREATE INDEX verification_sessions_expiry ON verification_sessions (expires_at)
    WHERE state NOT IN ('VERIFIED', 'REJECTED', 'EXPIRED', 'CANCELLED');
CREATE INDEX verification_sessions_review_due ON verification_sessions (review_due_at)
    WHERE state = 'MANUAL_REVIEW';

CREATE TRIGGER trg_verification_sessions_updated_at
    BEFORE UPDATE ON verification_sessions
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

-- ---------------------------------------------------------------- checks

CREATE TABLE verification_checks (
    check_id            uuid PRIMARY KEY,
    tenant_id           uuid        NOT NULL REFERENCES tenants (tenant_id),
    session_id          uuid        NOT NULL REFERENCES verification_sessions (session_id),

    check_type          text        NOT NULL,
    -- What the check is about within the session: the OVD being verified, the
    -- capture being evaluated. Not personal data; an internal reference.
    subject_ref         text        NOT NULL,

    -- An attempt, not a result. A retry is a new row pointing at the attempt it
    -- follows, so the history of what was tried is never rewritten.
    attempt_no          integer     NOT NULL CHECK (attempt_no > 0),
    attempt_cap         integer     NOT NULL CHECK (attempt_cap > 0),
    supersedes_check_id uuid        REFERENCES verification_checks (check_id),

    state               text        NOT NULL,
    version             integer     NOT NULL DEFAULT 1 CHECK (version > 0),

    provider_id         text        NOT NULL,
    lease_until         timestamptz,
    leased_by           text,
    last_error_code     text,

    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),

    -- The natural key of an attempt: the same attempt cannot be scheduled twice,
    -- whatever the caller's idempotency looks like.
    CONSTRAINT verification_checks_attempt_unique UNIQUE (session_id, check_type, subject_ref, attempt_no),
    CONSTRAINT verification_checks_within_cap CHECK (attempt_no <= attempt_cap),
    -- The first attempt supersedes nothing; every later one supersedes something.
    CONSTRAINT verification_checks_supersession_consistent CHECK (
        (attempt_no = 1 AND supersedes_check_id IS NULL) OR
        (attempt_no > 1 AND supersedes_check_id IS NOT NULL)
    )
);

ALTER TABLE verification_checks ADD CONSTRAINT verification_checks_state_known CHECK (state IN ('CANCELLED', 'COMPLETED', 'ERRORED', 'IN_PROGRESS', 'REQUESTED', 'TIMED_OUT'));

CREATE INDEX verification_checks_session ON verification_checks (session_id, check_type);
-- The lease sweeper's index.
CREATE INDEX verification_checks_lease ON verification_checks (lease_until)
    WHERE state = 'IN_PROGRESS';

CREATE TRIGGER trg_verification_checks_updated_at
    BEFORE UPDATE ON verification_checks
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

-- ---------------------------------------------------------------- evidence

CREATE TABLE evidence (
    evidence_id               uuid PRIMARY KEY,
    tenant_id                 uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id            uuid        NOT NULL REFERENCES institutions (institution_id),
    session_id                uuid        NOT NULL REFERENCES verification_sessions (session_id),
    -- Null only for the exhaustion record the core writes at the attempt cap.
    check_id                  uuid        UNIQUE REFERENCES verification_checks (check_id),

    evidence_type             text        NOT NULL CHECK (evidence_type IN (
                                  'DOCUMENT_SOURCE_SIGNATURE', 'DOCUMENT_INTEGRITY', 'DOCUMENT_EXPIRY',
                                  'INSTITUTION_OSV', 'LIVENESS', 'IDENTITY_MATCH', 'HOLDER_MATCH',
                                  'BIOMETRIC_AUTH', 'DUPLICATE_CHECK', 'SANCTIONS_SCREENING',
                                  'CREDENTIAL_AUTHENTICITY', 'CREDENTIAL_VALIDITY', 'CREDENTIAL_REUSE')),
    context                   text        NOT NULL CHECK (context IN (
                                  'INITIAL_KYC', 'CDD_REFRESH', 'CREDENTIAL_PRESENTATION', 'ONBOARDING_REUSE')),

    -- UNKNOWN is a result, not a missing one. It never becomes PASS, FAIL or zero.
    result                    text        NOT NULL CHECK (result IN ('PASS', 'FAIL', 'UNKNOWN')),
    reason_codes              text[]      NOT NULL DEFAULT '{}',
    -- Internal signals only; never exported to a relying party.
    signals                   jsonb       NOT NULL DEFAULT '{}'::jsonb,
    -- Integers, never floats, in anything canonical.
    quality                   integer     CHECK (quality BETWEEN 0 AND 1000),

    -- Provenance. Mandatory: a finding whose origin cannot be named is not
    -- evidence, and a stand-in result that cannot be told apart from a real one
    -- is how test data reaches production decisions.
    provider_id               text        NOT NULL CHECK (provider_id <> ''),
    provider_version          text        NOT NULL CHECK (provider_version <> ''),
    provider_class            text        NOT NULL CHECK (provider_class IN ('STAND_IN', 'UNVALIDATED_MODEL', 'VALIDATED')),
    model_id                  text,
    model_version             text,
    weights_digest            text,
    thresholds_version        text        NOT NULL CHECK (thresholds_version <> ''),

    -- Keyed, so duplicate captures are detectable without storing the capture,
    -- and the digest cannot be brute-forced back to it.
    input_digest              bytea       NOT NULL CHECK (length(input_digest) = 32),
    input_digest_key_version  integer     NOT NULL CHECK (input_digest_key_version > 0),

    capture_id                uuid,
    challenge_id              uuid,
    response_signature_status text        CHECK (response_signature_status IN ('VERIFIED', 'INVALID', 'NOT_SIGNED')),

    observed_at               timestamptz NOT NULL,
    recorded_at               timestamptz NOT NULL DEFAULT now(),
    valid_until               timestamptz NOT NULL,

    -- Mutable projection, maintained by the evidence state machine.
    state                     text        NOT NULL,
    version                   integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    consumed_by               uuid,
    updated_at                timestamptz NOT NULL DEFAULT now(),

    -- ML-derived evidence must name the model and the weights it came from, or a
    -- later model recall has no way to find what it affected.
    CONSTRAINT evidence_ml_provenance CHECK (
        evidence_type NOT IN ('LIVENESS', 'IDENTITY_MATCH', 'HOLDER_MATCH') OR
        (model_id IS NOT NULL AND model_version IS NOT NULL AND weights_digest IS NOT NULL)
    ),
    CONSTRAINT evidence_valid_after_observed CHECK (valid_until > observed_at),
    -- Consumed evidence records what consumed it, and nothing else does.
    CONSTRAINT evidence_consumed_by_consistent CHECK (
        (state = 'CONSUMED') = (consumed_by IS NOT NULL) OR
        (state = 'INVALIDATED' AND consumed_by IS NOT NULL)
    )
);

ALTER TABLE evidence ADD CONSTRAINT evidence_state_known CHECK (state IN ('ACTIVE', 'CONSUMED', 'EXPIRED', 'INVALIDATED', 'SUPERSEDED'));

-- One exhaustion record per session and evidence type: the NAT key for the
-- record the core writes when every attempt has failed.
CREATE UNIQUE INDEX evidence_exhaustion_unique ON evidence (session_id, evidence_type)
    WHERE check_id IS NULL;
CREATE INDEX evidence_session ON evidence (session_id, evidence_type, recorded_at);
CREATE INDEX evidence_input_digest ON evidence (tenant_id, input_digest);

-- Immutable core. Only the status projection may change; every column that
-- says what was found, by whom and about what is fixed at insert. Editing a
-- finding would rewrite what the system believed at the moment it decided.
CREATE OR REPLACE FUNCTION ukyc_evidence_core_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF ROW(OLD.evidence_id, OLD.tenant_id, OLD.institution_id, OLD.session_id, OLD.check_id,
           OLD.evidence_type, OLD.context, OLD.result, OLD.reason_codes, OLD.signals, OLD.quality,
           OLD.provider_id, OLD.provider_version, OLD.provider_class, OLD.model_id,
           OLD.model_version, OLD.weights_digest, OLD.thresholds_version, OLD.input_digest,
           OLD.input_digest_key_version, OLD.capture_id, OLD.challenge_id,
           OLD.response_signature_status, OLD.observed_at, OLD.recorded_at, OLD.valid_until)
       IS DISTINCT FROM
       ROW(NEW.evidence_id, NEW.tenant_id, NEW.institution_id, NEW.session_id, NEW.check_id,
           NEW.evidence_type, NEW.context, NEW.result, NEW.reason_codes, NEW.signals, NEW.quality,
           NEW.provider_id, NEW.provider_version, NEW.provider_class, NEW.model_id,
           NEW.model_version, NEW.weights_digest, NEW.thresholds_version, NEW.input_digest,
           NEW.input_digest_key_version, NEW.capture_id, NEW.challenge_id,
           NEW.response_signature_status, NEW.observed_at, NEW.recorded_at, NEW.valid_until)
    THEN
        RAISE EXCEPTION 'evidence % is immutable: only its status may change', OLD.evidence_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_evidence_core_immutable
    BEFORE UPDATE ON evidence
    FOR EACH ROW EXECUTE FUNCTION ukyc_evidence_core_immutable();

-- The status history. Append-only: the projection above says where evidence is,
-- this says how it got there.
CREATE TABLE evidence_status_events (
    status_event_id uuid PRIMARY KEY,
    evidence_id     uuid        NOT NULL REFERENCES evidence (evidence_id),
    tenant_id       uuid        NOT NULL REFERENCES tenants (tenant_id),
    status          text        NOT NULL CHECK (status IN ('ACTIVE', 'CONSUMED', 'SUPERSEDED', 'EXPIRED', 'INVALIDATED')),
    reason_code     text,
    consumed_by     uuid,
    actor_id        text        NOT NULL,
    at              timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT evidence_status_consumed_names_consumer CHECK (
        status <> 'CONSUMED' OR consumed_by IS NOT NULL
    )
);

-- Single consumption, enforced by the database as well as the state machine.
-- Two decisions resting on one piece of single-use evidence is an integrity
-- failure the kernel should never allow, and this makes it impossible even if it
-- tried.
CREATE UNIQUE INDEX evidence_status_single_consumption ON evidence_status_events (evidence_id)
    WHERE status = 'CONSUMED';
CREATE INDEX evidence_status_events_evidence ON evidence_status_events (evidence_id, at);

-- ---------------------------------------------------------------- privileges

GRANT SELECT, INSERT, UPDATE ON verification_sessions TO ukyc_app;
GRANT SELECT, INSERT, UPDATE ON verification_checks TO ukyc_app;
GRANT SELECT, INSERT, UPDATE ON evidence TO ukyc_app;
REVOKE DELETE ON verification_sessions, verification_checks, evidence FROM ukyc_app;

SELECT ukyc_make_append_only('evidence_status_events');

COMMIT;
