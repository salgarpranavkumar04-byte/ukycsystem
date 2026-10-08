-- Pre-disclosure decisions: the relier's own acceptance, before any claim is
-- materialised.
--
-- Design references:
--   docs/phase-1/04-credential-and-presentation.md §15.9
--   docs/phase-1/09-scoring-and-policy-boundaries.md §28.4, §28.5
--   docs/phase-1/10-state-machines.md §30.14 (HOLDER_VERIFIED → PRE_DISCLOSURE_ACCEPTED)

BEGIN;

-- A decision belongs to a verification session or to a transfer, never both.
-- A transfer's decision is the platform's record, in the platform's tenant,
-- taken for the relying institution.
ALTER TABLE decisions
    ALTER COLUMN session_id DROP NOT NULL,
    ADD COLUMN transfer_session_id uuid REFERENCES credential_transfer_sessions (transfer_session_id);

ALTER TABLE decisions
    DROP CONSTRAINT decisions_basis_matches_type,
    DROP CONSTRAINT decisions_onboarding_has_score_result;

ALTER TABLE decisions
    DROP CONSTRAINT decisions_decision_type_check,
    ADD CONSTRAINT decisions_decision_type_check CHECK (
        decision_type IN ('ONBOARDING', 'MANUAL_REVIEW_RESOLUTION', 'PRE_DISCLOSURE')),
    DROP CONSTRAINT decisions_outcome_check,
    ADD CONSTRAINT decisions_outcome_check CHECK (
        outcome IN ('VERIFIED', 'MANUAL_REVIEW', 'REJECTED', 'ACCEPT', 'REJECT')),
    -- One owner, and the outcomes each type may have.
    ADD CONSTRAINT decisions_one_subject CHECK (
        (session_id IS NULL) <> (transfer_session_id IS NULL)
    ),
    ADD CONSTRAINT decisions_type_matches_subject CHECK (
        CASE WHEN decision_type = 'PRE_DISCLOSURE'
             THEN transfer_session_id IS NOT NULL AND session_id IS NULL
                  AND outcome IN ('ACCEPT', 'REJECT') AND basis = 'AUTOMATED'
                  AND score_result_id IS NULL AND supersedes_decision_id IS NULL
             ELSE session_id IS NOT NULL AND transfer_session_id IS NULL
                  AND outcome IN ('VERIFIED', 'MANUAL_REVIEW', 'REJECTED')
        END
    ),
    -- Restored with PRE_DISCLOSURE alongside: a reviewer's resolution is the
    -- only decision that is not the platform's own automatic one.
    ADD CONSTRAINT decisions_basis_matches_type CHECK (
        (decision_type = 'MANUAL_REVIEW_RESOLUTION') = (basis = 'MANUAL_REVIEW')
    ),
    -- An onboarding decision still always follows a score result, NOT_SCORED
    -- included; a pre-disclosure decision has nothing to score.
    ADD CONSTRAINT decisions_onboarding_has_score_result CHECK (
        decision_type <> 'ONBOARDING' OR score_result_id IS NOT NULL
    );

-- One standing decision per transfer, as for a session.
CREATE UNIQUE INDEX decisions_one_final_transfer ON decisions (transfer_session_id)
    WHERE state = 'FINAL' AND transfer_session_id IS NOT NULL;

-- The subject is immutable with the rest of the decision.
CREATE OR REPLACE FUNCTION ukyc_decisions_core_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF ROW(OLD.decision_id, OLD.tenant_id, OLD.institution_id, OLD.session_id, OLD.transfer_session_id,
           OLD.decision_type, OLD.outcome, OLD.rule, OLD.reason_codes, OLD.gate_results, OLD.score_result_id,
           OLD.policy_version, OLD.policy_digest, OLD.basis, OLD.decided_by,
           OLD.supersedes_decision_id, OLD.decided_at)
       IS DISTINCT FROM
       ROW(NEW.decision_id, NEW.tenant_id, NEW.institution_id, NEW.session_id, NEW.transfer_session_id,
           NEW.decision_type, NEW.outcome, NEW.rule, NEW.reason_codes, NEW.gate_results, NEW.score_result_id,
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

COMMIT;
