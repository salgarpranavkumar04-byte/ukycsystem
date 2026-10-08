-- Identity anchors, resolution and institution-driven reuse (Phase 2B steps
-- 8–9, ADR-029, ADR-030).
--
-- identity_anchors is uKYC-internal: one row per person uKYC has recognised,
-- never returned by any API, notice, webhook or credential. Institutions keep
-- their own pairwise relationship to it — their identity block. A person is
-- recognised only by an identifier inside a government-signed document that
-- passed verification, keyed so that the column alone reveals nothing.

BEGIN;

CREATE TABLE identity_anchors (
    anchor_id   uuid PRIMARY KEY,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE anchor_resolution_keys (
    resolution_index bytea   PRIMARY KEY CHECK (length(resolution_index) = 32),
    anchor_id        uuid    NOT NULL REFERENCES identity_anchors (anchor_id),
    index_type       text    NOT NULL CHECK (index_type ~ '^[A-Z][A-Z0-9_:]*$'),
    key_version      integer NOT NULL CHECK (key_version > 0),
    created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX anchor_resolution_keys_anchor ON anchor_resolution_keys (anchor_id);

ALTER TABLE identity_blocks ADD COLUMN anchor_id uuid REFERENCES identity_anchors (anchor_id);
CREATE INDEX identity_blocks_anchor ON identity_blocks (anchor_id) WHERE anchor_id IS NOT NULL;

-- A relying institution's request to reuse another institution's
-- verification. What uKYC keeps is the decision trail: which credential, under
-- which consent, released when. The package itself is sealed to the relier and
-- passes through without being kept.
CREATE TABLE reuse_requests (
    request_id              uuid PRIMARY KEY,
    tenant_id               uuid        NOT NULL REFERENCES tenants (tenant_id),
    relier_institution_id   uuid        NOT NULL REFERENCES institutions (institution_id),
    purpose_code            text        NOT NULL CHECK (purpose_code ~ '^[A-Z][A-Z0-9_]*$'),
    requested_claims        text[]      NOT NULL CHECK (cardinality(requested_claims) > 0),
    source_document_digest  bytea       NOT NULL CHECK (length(source_document_digest) = 32),
    consent_artefact_digest bytea       NOT NULL CHECK (length(consent_artefact_digest) = 32),
    credential_id           uuid        REFERENCES credentials (credential_id),
    outcome                 text        NOT NULL,
    reason_code             text        CHECK (reason_code IS NULL OR reason_code ~ '^[A-Z][A-Z0-9_]*$'),
    created_at              timestamptz NOT NULL DEFAULT now(),
    accepted_at             timestamptz,
    CONSTRAINT reuse_requests_outcome_allowed CHECK (outcome IN ('RELEASED', 'NO_ELIGIBLE_VERIFICATION', 'REFUSED')),
    CONSTRAINT reuse_requests_released_names_credential CHECK ((outcome = 'RELEASED') = (credential_id IS NOT NULL))
);
CREATE INDEX reuse_requests_tenant ON reuse_requests (tenant_id, created_at);

GRANT SELECT, INSERT ON identity_anchors, anchor_resolution_keys TO ukyc_app;
GRANT SELECT, INSERT, UPDATE ON reuse_requests TO ukyc_app;
REVOKE DELETE ON identity_anchors, anchor_resolution_keys, reuse_requests FROM ukyc_app;

COMMIT;
