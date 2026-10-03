-- A session can wait for the customer, not only for a reviewer (P2.5).
--
-- STEP_UP_REQUIRED is a separate state from MANUAL_REVIEW because the two wait
-- on different people. A reviewer is staff and has an SLA; a customer is not and
-- does not, and counting one as the other would make a queue of customers look
-- like a backlog of work nobody is doing.
--
-- It is not terminal: a session waiting on a person is still in flight.
BEGIN;

ALTER TABLE verification_sessions DROP CONSTRAINT verification_sessions_state_known;
ALTER TABLE verification_sessions ADD CONSTRAINT verification_sessions_state_known
    CHECK (state IN ('CANCELLED', 'CREATED', 'DECISION_MADE', 'DOCUMENT_PENDING', 'DOCUMENT_VERIFIED',
                     'EXPIRED', 'IDENTITY_PENDING', 'IDENTITY_VERIFIED', 'LIVENESS_PENDING',
                     'LIVENESS_VERIFIED', 'MANUAL_REVIEW', 'REJECTED', 'REUSE_EVIDENCE_PENDING',
                     'REUSE_EVIDENCE_VERIFIED', 'SCORING', 'STEP_UP_REQUIRED', 'VERIFIED'));


-- The decision that parks it has to be storable too. ACCEPT and REJECT are the
-- pre-disclosure outcomes, which share this column.
ALTER TABLE decisions DROP CONSTRAINT decisions_outcome_check;
ALTER TABLE decisions ADD CONSTRAINT decisions_outcome_check
    CHECK (outcome IN ('VERIFIED', 'MANUAL_REVIEW', 'REJECTED', 'STEP_UP_REQUIRED', 'ACCEPT', 'REJECT'));

-- An onboarding decision may now be a step-up. The pre-disclosure branch is
-- untouched: ACCEPT and REJECT are its only outcomes, and binding the outcome
-- set to the decision type is what stops one leaking into the other.
ALTER TABLE decisions DROP CONSTRAINT decisions_type_matches_subject;
ALTER TABLE decisions ADD CONSTRAINT decisions_type_matches_subject CHECK (
    CASE WHEN decision_type = 'PRE_DISCLOSURE'
         THEN transfer_session_id IS NOT NULL AND session_id IS NULL
              AND outcome IN ('ACCEPT', 'REJECT') AND basis = 'AUTOMATED'
              AND score_result_id IS NULL AND supersedes_decision_id IS NULL
         ELSE session_id IS NOT NULL AND transfer_session_id IS NULL
              AND outcome IN ('VERIFIED', 'MANUAL_REVIEW', 'REJECTED', 'STEP_UP_REQUIRED')
    END);

-- A decision that can be superseded is one that parked the session to wait for
-- somebody. That used to mean a reviewer and now also means a customer.
--
-- The invariant it exists for is unchanged and still holds: VERIFIED and
-- REJECTED are answers, not waiting rooms, and the database refuses to let
-- either be superseded by a later decision.
ALTER TABLE decisions DROP CONSTRAINT decisions_only_review_is_superseded;
ALTER TABLE decisions ADD CONSTRAINT decisions_only_review_is_superseded
    CHECK (state <> 'SUPERSEDED' OR outcome IN ('MANUAL_REVIEW', 'STEP_UP_REQUIRED'));

COMMIT;
