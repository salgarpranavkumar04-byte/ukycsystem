-- Restore migration 000011's index. This refuses rather than silently dropping
-- rows: if a session has been scored again after an engine fault, the earlier
-- index cannot be rebuilt, and deciding which of the two results to delete is
-- not a migration's business.
--
-- The refusal leaves golang-migrate's version marked dirty, because from its
-- side a migration failed. The schema is untouched — the check below raises
-- before any DDL runs — so the recovery is `migrate force -version 38` once the
-- duplicated inputs have been dealt with. Verified by running it.
DO $$
DECLARE
    clashes bigint;
BEGIN
    SELECT count(*) INTO clashes FROM (
        SELECT session_id, input_hash, model_version
          FROM score_results
         WHERE status <> 'NOT_SCORED'
      GROUP BY session_id, input_hash, model_version
        HAVING count(*) > 1) AS duplicated;
    IF clashes > 0 THEN
        RAISE EXCEPTION 'cannot restore score_results_input_unique: % input(s) have been scored more than once after an engine fault. Resolve them first; a migration will not choose which result to discard.', clashes;
    END IF;
END $$;

DROP INDEX score_results_input_unique;

CREATE UNIQUE INDEX score_results_input_unique ON score_results (session_id, input_hash, model_version)
    WHERE status <> 'NOT_SCORED';
