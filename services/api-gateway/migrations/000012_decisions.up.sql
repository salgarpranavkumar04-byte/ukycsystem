-- Decisions.
--
-- Design references:
--   docs/phase-1/09-scoring-and-policy-boundaries.md §28.4, §28.5
--   docs/phase-1/10-state-machines.md §30.19

BEGIN;

CREATE TABLE decisions (
    decision_id            uuid PRIMARY KEY,
    tenant_id              uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id         uuid        NOT NULL REFERENCES institutions (institution_id),
    session_id             uuid        NOT NULL REFERENCES verification_sessions (session_id),

    decision_type          text        NOT NULL CHECK (decision_type IN ('ONBOARDING', 'MANUAL_REVIEW_RESOLUTION')),
    outcome                text        NOT NULL CHECK (outcome IN ('VERIFIED', 'MANUAL_REVIEW', 'REJECTED')),
    -- The §28.4 row, or the reviewer, that produced the outcome.
    rule                   text        NOT NULL CHECK (rule ~ '^[A-Z0-9_]+$'),
    reason_codes           text[]      NOT NULL,
    -- {gate_id: PASS | FAIL | UNKNOWN}, as evaluated for this decision.
    gate_results           jsonb       NOT NULL CHECK (jsonb_typeof(gate_results) = 'object'),
    score_result_id        uuid,

    -- The exact rules that decided: the version an operator reads, and the
    -- digest of the file as loaded, which cannot be reused for different rules.
    policy_version         text        NOT NULL CHECK (policy_version ~ '^policy-v[0-9]+\.[0-9]+\.[0-9]+$'),
    policy_digest          text        NOT NULL CHECK (policy_digest ~ '^sha256:[0-9a-f]{64}$'),

    basis                  text        NOT NULL CHECK (basis IN ('AUTOMATED', 'MANUAL_REVIEW')),
    -- A service identity or a pseudonymous reviewer id; never a name.
    decided_by             text        NOT NULL CHECK (decided_by <> ''),

    supersedes_decision_id uuid,
    superseded_by          uuid,

    state                  text        NOT NULL,
    version                integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    decided_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT decisions_basis_matches_type CHECK (
        (decision_type = 'ONBOARDING') = (basis = 'AUTOMATED')
    ),
    -- A reviewer ends a review; a resolution to MANUAL_REVIEW would be a review
    -- that never ends.
    CONSTRAINT decisions_resolution_is_final_outcome CHECK (
        decision_type <> 'MANUAL_REVIEW_RESOLUTION' OR outcome IN ('VERIFIED', 'REJECTED')
    ),
    CONSTRAINT decisions_resolution_supersedes CHECK (
        decision_type <> 'MANUAL_REVIEW_RESOLUTION' OR supersedes_decision_id IS NOT NULL
    ),
    -- An onboarding decision always follows a score result, NOT_SCORED included.
    CONSTRAINT decisions_onboarding_has_score_result CHECK (
        decision_type <> 'ONBOARDING' OR score_result_id IS NOT NULL
    ),
    -- Only a MANUAL_REVIEW outcome is ever superseded. A superseded VERIFIED or
    -- REJECTED would be a reversal without a review.
    CONSTRAINT decisions_only_review_is_superseded CHECK (state <> 'SUPERSEDED' OR outcome = 'MANUAL_REVIEW'),
    CONSTRAINT decisions_superseded_names_successor CHECK ((state = 'SUPERSEDED') = (superseded_by IS NOT NULL)),
    CONSTRAINT decisions_not_self_referencing CHECK (
        superseded_by IS DISTINCT FROM decision_id AND supersedes_decision_id IS DISTINCT FROM decision_id
    ),

    -- Everything a decision references belongs to its own session.
    CONSTRAINT decisions_session_key UNIQUE (decision_id, session_id),
    CONSTRAINT decisions_score_result_same_session FOREIGN KEY (score_result_id, session_id)
        REFERENCES score_results (score_result_id, session_id),
    CONSTRAINT decisions_supersedes_same_session FOREIGN KEY (supersedes_decision_id, session_id)
        REFERENCES decisions (decision_id, session_id),
    CONSTRAINT decisions_superseded_by_same_session FOREIGN KEY (superseded_by, session_id)
        REFERENCES decisions (decision_id, session_id) DEFERRABLE INITIALLY DEFERRED
);

ALTER TABLE decisions ADD CONSTRAINT decisions_state_known CHECK (state IN ('FINAL', 'SUPERSEDED'));

-- A session has one standing decision; the rest is history.
CREATE UNIQUE INDEX decisions_one_final ON decisions (session_id) WHERE state = 'FINAL';
CREATE UNIQUE INDEX decisions_supersedes_once ON decisions (supersedes_decision_id)
    WHERE supersedes_decision_id IS NOT NULL;
CREATE INDEX decisions_institution_outcome ON decisions (institution_id, outcome, decided_at);

CREATE OR REPLACE FUNCTION ukyc_decisions_core_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF ROW(OLD.decision_id, OLD.tenant_id, OLD.institution_id, OLD.session_id, OLD.decision_type,
           OLD.outcome, OLD.rule, OLD.reason_codes, OLD.gate_results, OLD.score_result_id,
           OLD.policy_version, OLD.policy_digest, OLD.basis, OLD.decided_by,
           OLD.supersedes_decision_id, OLD.decided_at)
       IS DISTINCT FROM
       ROW(NEW.decision_id, NEW.tenant_id, NEW.institution_id, NEW.session_id, NEW.decision_type,
           NEW.outcome, NEW.rule, NEW.reason_codes, NEW.gate_results, NEW.score_result_id,
           NEW.policy_version, NEW.policy_digest, NEW.basis, NEW.decided_by,
           NEW.supersedes_decision_id, NEW.decided_at)
    THEN
        RAISE EXCEPTION 'decision % is immutable: only its lifecycle may change', OLD.decision_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.superseded_by IS NOT NULL AND NEW.superseded_by IS DISTINCT FROM OLD.superseded_by THEN
        RAISE EXCEPTION 'decision % already names its successor', OLD.decision_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_decisions_core_immutable
    BEFORE UPDATE ON decisions
    FOR EACH ROW EXECUTE FUNCTION ukyc_decisions_core_immutable();

GRANT SELECT, INSERT, UPDATE ON decisions TO ukyc_app;
REVOKE DELETE ON decisions FROM ukyc_app;

COMMIT;
