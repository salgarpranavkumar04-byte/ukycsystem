BEGIN;

DELETE FROM decisions WHERE decision_type = 'PRE_DISCLOSURE';

DROP INDEX IF EXISTS decisions_one_final_transfer;

ALTER TABLE decisions
    DROP CONSTRAINT IF EXISTS decisions_one_subject,
    DROP CONSTRAINT IF EXISTS decisions_type_matches_subject,
    DROP CONSTRAINT IF EXISTS decisions_basis_matches_type,
    DROP CONSTRAINT IF EXISTS decisions_decision_type_check,
    ADD CONSTRAINT decisions_decision_type_check CHECK (
        decision_type IN ('ONBOARDING', 'MANUAL_REVIEW_RESOLUTION')),
    DROP CONSTRAINT IF EXISTS decisions_outcome_check,
    ADD CONSTRAINT decisions_outcome_check CHECK (outcome IN ('VERIFIED', 'MANUAL_REVIEW', 'REJECTED')),
    ADD CONSTRAINT decisions_basis_matches_type CHECK ((decision_type = 'ONBOARDING') = (basis = 'AUTOMATED')),
    DROP COLUMN transfer_session_id,
    ALTER COLUMN session_id SET NOT NULL;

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

COMMIT;
