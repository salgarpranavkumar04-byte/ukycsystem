-- Reuse onboarding: a session that decides on a delivery rather than on
-- documents (docs/phase-1/10-state-machines.md §30.4, 02 §8.5).
--
-- The session type and the states have existed since 000008. What was missing
-- is what ties a reuse session to the one delivery it onboards on.

BEGIN;

-- A reuse session names the delivery it decided on; nothing else may.
ALTER TABLE verification_sessions
    ADD CONSTRAINT verification_sessions_transfer_fkey
    FOREIGN KEY (transfer_session_id) REFERENCES credential_transfer_sessions (transfer_session_id);

ALTER TABLE verification_sessions ADD CONSTRAINT verification_sessions_reuse_names_a_transfer CHECK (
    (session_type = 'ONBOARDING_REUSE') = (transfer_session_id IS NOT NULL));

-- One live reuse session per delivery. A delivery is one holder's one
-- presentation: onboarding on it twice would be two customers from one
-- consent, and re-onboarding after a rejection would be a retry of someone
-- else's decision. A session that was cancelled or expired decided nothing, so
-- the relier may start again.
CREATE UNIQUE INDEX verification_sessions_one_reuse_per_transfer
    ON verification_sessions (transfer_session_id)
    WHERE session_type = 'ONBOARDING_REUSE' AND state NOT IN ('CANCELLED', 'EXPIRED');

-- A block a reuse session provisions came to exist another way (02 §7.1), and
-- says so: what a block was built from is not something to infer later.
ALTER TABLE identity_blocks DROP CONSTRAINT identity_blocks_origin_check;
ALTER TABLE identity_blocks ADD CONSTRAINT identity_blocks_origin_check
    CHECK (origin IN ('DIRECT_ONBOARDING', 'ONBOARDING_REUSE'));

COMMIT;
