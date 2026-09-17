BEGIN;

DROP TABLE IF EXISTS score_features;
DROP TABLE IF EXISTS score_results;
DROP FUNCTION IF EXISTS ukyc_score_results_core_immutable();

COMMIT;
