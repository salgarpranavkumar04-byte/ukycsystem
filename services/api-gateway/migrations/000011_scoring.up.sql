-- Score results and the features that produced them.
--
-- Design references:
--   docs/phase-1/09-scoring-and-policy-boundaries.md §27.3, §27.4
--   docs/phase-1/10-state-machines.md §30.18
--   docs/phase-1/11-events-audit-data-model-cache.md §33

BEGIN;

-- ---------------------------------------------------------------- results

CREATE TABLE score_results (
    score_result_id            uuid PRIMARY KEY,
    tenant_id                  uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id             uuid        NOT NULL REFERENCES institutions (institution_id),
    session_id                 uuid        NOT NULL REFERENCES verification_sessions (session_id),

    status                     text        NOT NULL CHECK (status IN ('GENERATED', 'NOT_SCORED', 'ERRORED')),
    score                      integer     CHECK (score BETWEEN 0 AND 1000),
    score_components           jsonb,
    tier                       text,
    -- Advisory only. Policy decides.
    decision_candidate         text        CHECK (decision_candidate IN ('VERIFIED', 'MANUAL_REVIEW', 'REJECTED')),
    reason_codes               text[]      NOT NULL,

    -- Every version that produced this result, so it can be explained with the
    -- artefacts that made it long after they have been replaced.
    input_schema               text        NOT NULL CHECK (input_schema <> ''),
    model_version              text        NOT NULL CHECK (model_version <> ''),
    scoring_config_version     text        NOT NULL CHECK (scoring_config_version <> ''),
    feature_schema_version     text        NOT NULL CHECK (feature_schema_version <> ''),
    engine_build_digest        text        NOT NULL CHECK (engine_build_digest <> ''),

    -- Keyed, not a bare hash: the input is a few small integers and enums, and
    -- a plain digest of it could be reversed by enumeration.
    input_hash                 bytea       NOT NULL CHECK (length(input_hash) = 32),
    input_hash_key_version     integer     NOT NULL CHECK (input_hash_key_version > 0),

    supersedes_score_result_id uuid,
    superseded_by              uuid,

    state                      text        NOT NULL,
    version                    integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    generated_at               timestamptz NOT NULL DEFAULT now(),
    updated_at                 timestamptz NOT NULL DEFAULT now(),

    -- There is never a default score (§27.5).
    CONSTRAINT score_results_score_only_when_generated CHECK ((status = 'GENERATED') = (score IS NOT NULL)),
    CONSTRAINT score_results_detail_only_when_generated CHECK (
        status = 'GENERATED' OR (score_components IS NULL AND tier IS NULL AND decision_candidate IS NULL)
    ),
    CONSTRAINT score_results_unscored_has_reason CHECK (status = 'GENERATED' OR cardinality(reason_codes) > 0),
    -- The state is the status until a re-score replaces it. NOT_SCORED is final:
    -- a failed gate is not something a re-score can revisit.
    CONSTRAINT score_results_state_follows_status CHECK (
        state = status OR (state = 'SUPERSEDED' AND status <> 'NOT_SCORED')
    ),
    CONSTRAINT score_results_superseded_names_successor CHECK ((state = 'SUPERSEDED') = (superseded_by IS NOT NULL)),
    -- Supersession stays inside one session, in both directions. The keys carry
    -- the session, so the database refuses a cross-session link even if the
    -- service guard were bypassed.
    CONSTRAINT score_results_session_key UNIQUE (score_result_id, session_id),
    CONSTRAINT score_results_supersedes_same_session FOREIGN KEY (supersedes_score_result_id, session_id)
        REFERENCES score_results (score_result_id, session_id),
    -- Deferred: a re-score marks its predecessor before inserting itself, so
    -- that at no instant does a session have two current results.
    CONSTRAINT score_results_superseded_by_same_session FOREIGN KEY (superseded_by, session_id)
        REFERENCES score_results (score_result_id, session_id) DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT score_results_not_self_referencing CHECK (
        superseded_by IS DISTINCT FROM score_result_id AND supersedes_score_result_id IS DISTINCT FROM score_result_id
    )
);

ALTER TABLE score_results ADD CONSTRAINT score_results_state_known CHECK (state IN ('ERRORED', 'GENERATED', 'NOT_SCORED', 'SUPERSEDED'));

-- Natural keys (§30.18). The same input scored by the same model is the same
-- result, whatever command asked for it.
CREATE UNIQUE INDEX score_results_input_unique ON score_results (session_id, input_hash, model_version)
    WHERE status <> 'NOT_SCORED';
CREATE UNIQUE INDEX score_results_not_scored_unique ON score_results (session_id)
    WHERE status = 'NOT_SCORED';
-- A session has at most one current result; everything else is history.
CREATE UNIQUE INDEX score_results_one_current ON score_results (session_id)
    WHERE state <> 'SUPERSEDED';
-- A result is superseded once, by one successor.
CREATE UNIQUE INDEX score_results_supersedes_once ON score_results (supersedes_score_result_id)
    WHERE supersedes_score_result_id IS NOT NULL;

-- Everything but the lifecycle is immutable, for every role including the
-- owner. A stored score is never recomputed after a version bump (§27.4); this
-- makes "never" a property of the database rather than of the code.
CREATE OR REPLACE FUNCTION ukyc_score_results_core_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF ROW(OLD.score_result_id, OLD.tenant_id, OLD.institution_id, OLD.session_id, OLD.status,
           OLD.score, OLD.score_components, OLD.tier, OLD.decision_candidate, OLD.reason_codes,
           OLD.input_schema, OLD.model_version, OLD.scoring_config_version, OLD.feature_schema_version,
           OLD.engine_build_digest, OLD.input_hash, OLD.input_hash_key_version,
           OLD.supersedes_score_result_id, OLD.generated_at)
       IS DISTINCT FROM
       ROW(NEW.score_result_id, NEW.tenant_id, NEW.institution_id, NEW.session_id, NEW.status,
           NEW.score, NEW.score_components, NEW.tier, NEW.decision_candidate, NEW.reason_codes,
           NEW.input_schema, NEW.model_version, NEW.scoring_config_version, NEW.feature_schema_version,
           NEW.engine_build_digest, NEW.input_hash, NEW.input_hash_key_version,
           NEW.supersedes_score_result_id, NEW.generated_at)
    THEN
        RAISE EXCEPTION 'score result % is immutable: only its lifecycle may change', OLD.score_result_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.superseded_by IS NOT NULL AND NEW.superseded_by IS DISTINCT FROM OLD.superseded_by THEN
        RAISE EXCEPTION 'score result % already names its successor', OLD.score_result_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_score_results_core_immutable
    BEFORE UPDATE ON score_results
    FOR EACH ROW EXECUTE FUNCTION ukyc_score_results_core_immutable();

-- ---------------------------------------------------------------- features

-- The features a result was computed from, one row each. Append-only: they
-- are what the input hash covers, and a feature that could change afterwards
-- would make the hash describe something that no longer exists.
CREATE TABLE score_features (
    score_result_id        uuid        NOT NULL REFERENCES score_results (score_result_id),
    tenant_id              uuid        NOT NULL REFERENCES tenants (tenant_id),
    session_id             uuid        NOT NULL REFERENCES verification_sessions (session_id),
    feature                text        NOT NULL CHECK (feature ~ '^[a-z][a-z0-9_]*$'),
    value_ppm              integer     NOT NULL CHECK (value_ppm BETWEEN 0 AND 1000000),
    confidence_ppm         integer     NOT NULL CHECK (confidence_ppm BETWEEN 0 AND 1000000),
    source_evidence_ids    uuid[]      NOT NULL,
    provider_class         text        NOT NULL CHECK (provider_class IN ('STAND_IN', 'UNVALIDATED_MODEL', 'VALIDATED')),
    feature_schema_version text        NOT NULL CHECK (feature_schema_version <> ''),
    recorded_at            timestamptz NOT NULL DEFAULT now(),

    PRIMARY KEY (score_result_id, feature)
);

CREATE INDEX score_features_session ON score_features (session_id);

SELECT ukyc_make_append_only('score_features');

-- ---------------------------------------------------------------- privileges

-- score_features took its privileges from ukyc_make_append_only.
GRANT SELECT, INSERT, UPDATE ON score_results TO ukyc_app;
REVOKE DELETE ON score_results FROM ukyc_app;

COMMIT;
