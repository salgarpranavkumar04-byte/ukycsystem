-- Evidence invalidation and its review task (P2.9, R-24).
--
-- Flow F's third trigger. A finding is withdrawn — a provider found spoofable,
-- a stand-in accepted where it should not have been — and every reliance whose
-- basis consumed it needs somebody to decide whether it still stands. The
-- platform does not decide that for them: a review task is opened in each
-- relier's own tenant, about its own link, and closed by that relier with its
-- answer.
--
-- A task names the recipient's own subject and nothing else: never the evidence
-- id of another tenant, never the issuer, never another relier.

BEGIN;

CREATE TABLE review_tasks (
    task_id         uuid PRIMARY KEY,
    tenant_id       uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id  uuid        NOT NULL REFERENCES institutions (institution_id),
    task_type       text        NOT NULL CHECK (task_type ~ '^[A-Z][A-Z0-9_]*$'),
    subject_type    text        NOT NULL CHECK (subject_type ~ '^[a-z][a-z0-9_]*$'),
    subject_id      uuid        NOT NULL,
    reason_class    text        CHECK (reason_class IS NULL OR reason_class ~ '^[A-Z][A-Z0-9_]*$'),
    source_event_id uuid        NOT NULL REFERENCES domain_events (event_id),
    created_at      timestamptz NOT NULL DEFAULT now(),
    -- The answer. A task is open until its recipient gives one, and the answer
    -- is never rewritten afterwards.
    resolution      text,
    resolved_at     timestamptz,
    resolved_by     text,

    CONSTRAINT review_tasks_resolution_allowed
        CHECK (resolution IS NULL OR resolution IN ('RELIANCE_UPHELD', 'RELIANCE_WITHDRAWN')),
    CONSTRAINT review_tasks_resolved_completely
        CHECK ((resolution IS NULL) = (resolved_at IS NULL) AND (resolved_at IS NULL) = (resolved_by IS NULL)),
    -- One task per event and subject: a router that runs twice opens one.
    CONSTRAINT review_tasks_once UNIQUE (tenant_id, task_type, subject_id, source_event_id)
);
CREATE INDEX review_tasks_open ON review_tasks (tenant_id, created_at) WHERE resolved_at IS NULL;

-- What rested on a finding is a question asked by evidence id, across all five
-- kinds of finding a basis names.
CREATE INDEX reliance_link_basis_authenticity ON reliance_link_basis (authenticity_evidence_id);
CREATE INDEX reliance_link_basis_validity ON reliance_link_basis (validity_evidence_id);
CREATE INDEX reliance_link_basis_liveness ON reliance_link_basis (liveness_evidence_id);
CREATE INDEX reliance_link_basis_holder_match ON reliance_link_basis (holder_match_evidence_id);
CREATE INDEX reliance_link_basis_reuse ON reliance_link_basis (reuse_evidence_id);

GRANT SELECT, INSERT, UPDATE ON review_tasks TO ukyc_app;
REVOKE DELETE ON review_tasks FROM ukyc_app;

COMMIT;
