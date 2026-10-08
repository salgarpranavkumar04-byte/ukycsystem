-- An engine fault is not a result about the input.
--
-- `score_results_input_unique` (migration 000011) rests on determinism: the
-- same input scored by the same model is the same result, so a second row for
-- one input would be noise. That reasoning holds for every result that is a
-- function of its input — a real score, a missing feature, an out-of-range
-- value — and fails for the three reasons that say the engine itself broke.
-- ENGINE_FAILED, TIMEOUT and MODEL_VERSION_UNAVAILABLE describe the engine at a
-- moment, not the input; the same input scored again by a working engine
-- legitimately gives a real score.
--
-- Without this, a session whose engine failed could never be scored again: the
-- broken engine's verdict was the permanent answer for that input, and §39's F6
-- recovery ("fix engine; rescore") was unreachable. Found by T-FR-06 in
-- Sprint 1.9, which could not get past it.
--
-- History is still append-only: the earlier ERRORED result is superseded, never
-- edited, and `score_results_one_current` still allows a session exactly one
-- current result.

DROP INDEX score_results_input_unique;

CREATE UNIQUE INDEX score_results_input_unique ON score_results (session_id, input_hash, model_version)
    WHERE status <> 'NOT_SCORED'
      AND NOT (status = 'ERRORED'
               AND reason_codes && ARRAY['ENGINE_FAILED', 'TIMEOUT', 'MODEL_VERSION_UNAVAILABLE']::text[]);
