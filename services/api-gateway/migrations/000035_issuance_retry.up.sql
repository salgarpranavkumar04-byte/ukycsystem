-- A failed issuance is history, not a bar (18 §D.2's retry row).
--
-- One job per block version and policy made a failed attempt permanent: the
-- block version could never be issued again, whatever the issuer fixed. What
-- the rule is for is that two live attempts for one version must not race for
-- the same status index, and that a repeated request returns the job already
-- made. Both hold with the rule applied to live jobs only, and a retry becomes
-- what §D.2 says it is: a new attempt.

BEGIN;

ALTER TABLE issuance_jobs DROP CONSTRAINT issuance_jobs_one_per_block_version;

CREATE UNIQUE INDEX issuance_jobs_one_per_block_version ON issuance_jobs (block_id, block_version, policy_version)
    WHERE state NOT IN ('FAILED', 'CANCELLED');

COMMIT;
