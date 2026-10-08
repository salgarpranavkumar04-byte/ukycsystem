BEGIN;
-- Narrowing back fails while any session is waiting for a customer, which is
-- correct: there is nowhere else for those sessions to be.
ALTER TABLE verification_sessions DROP CONSTRAINT verification_sessions_state_known;
ALTER TABLE verification_sessions ADD CONSTRAINT verification_sessions_state_known
    CHECK (state IN ('CANCELLED', 'CREATED', 'DECISION_MADE', 'DOCUMENT_PENDING', 'DOCUMENT_VERIFIED',
                     'EXPIRED', 'IDENTITY_PENDING', 'IDENTITY_VERIFIED', 'LIVENESS_PENDING',
                     'LIVENESS_VERIFIED', 'MANUAL_REVIEW', 'REJECTED', 'REUSE_EVIDENCE_PENDING',
                     'REUSE_EVIDENCE_VERIFIED', 'SCORING', 'VERIFIED'));

ALTER TABLE decisions DROP CONSTRAINT decisions_outcome_check;
ALTER TABLE decisions ADD CONSTRAINT decisions_outcome_check
    CHECK (outcome IN ('VERIFIED', 'MANUAL_REVIEW', 'REJECTED', 'ACCEPT', 'REJECT'));

ALTER TABLE decisions DROP CONSTRAINT decisions_type_matches_subject;
ALTER TABLE decisions ADD CONSTRAINT decisions_type_matches_subject CHECK (
    CASE WHEN decision_type = 'PRE_DISCLOSURE'
         THEN transfer_session_id IS NOT NULL AND session_id IS NULL
              AND outcome IN ('ACCEPT', 'REJECT') AND basis = 'AUTOMATED'
              AND score_result_id IS NULL AND supersedes_decision_id IS NULL
         ELSE session_id IS NOT NULL AND transfer_session_id IS NULL
              AND outcome IN ('VERIFIED', 'MANUAL_REVIEW', 'REJECTED')
    END);

ALTER TABLE decisions DROP CONSTRAINT decisions_only_review_is_superseded;
ALTER TABLE decisions ADD CONSTRAINT decisions_only_review_is_superseded
    CHECK (state <> 'SUPERSEDED' OR outcome = 'MANUAL_REVIEW');

COMMIT;
