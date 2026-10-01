BEGIN;

-- The stricter rule can only come back where nothing has used the looser one:
-- a block version with a failed attempt and a later one cannot satisfy a plain
-- unique constraint, and discarding either attempt would be discarding the
-- record of what was tried. So this refuses, and says what to look at.
DO $$
DECLARE
    retried integer;
BEGIN
    SELECT count(*) INTO retried FROM (
        SELECT block_id, block_version, policy_version FROM issuance_jobs
         GROUP BY block_id, block_version, policy_version HAVING count(*) > 1) AS duplicates;
    IF retried > 0 THEN
        RAISE EXCEPTION 'cannot restore issuance_jobs_one_per_block_version: % block versions have been issued more than once (a failed attempt and its retry)', retried;
    END IF;
END;
$$;

DROP INDEX IF EXISTS issuance_jobs_one_per_block_version;
ALTER TABLE issuance_jobs ADD CONSTRAINT issuance_jobs_one_per_block_version
    UNIQUE (block_id, block_version, policy_version);

COMMIT;
