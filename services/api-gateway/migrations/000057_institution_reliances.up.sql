-- Phase 2B step 9's acceptance and step 10: what a relier relied on, and the
-- changes it is told about. In institution custody the relier's record of the
-- person is its own pairwise relationship (anchor_relationships) and its own
-- node; this is the platform's record of which issuer's credential lineage
-- that relationship rests on, so a change to it reaches the relier. A change
-- is offered as a notice; the successor is collected by a brokered release
-- from the issuer's node, sealed to the relier — never through a holder.
BEGIN;

CREATE TABLE institution_reliances (
    reliance_id             uuid        PRIMARY KEY,
    tenant_id               uuid        NOT NULL REFERENCES tenants (tenant_id),
    relier_institution_id   uuid        NOT NULL REFERENCES institutions (institution_id),
    issuer_institution_id   uuid        NOT NULL REFERENCES institutions (institution_id),
    relationship_ref        text        NOT NULL REFERENCES anchor_relationships (relationship_ref),
    reuse_request_id        uuid        NOT NULL UNIQUE REFERENCES reuse_requests (request_id),
    lineage_id              uuid        NOT NULL,
    -- The credential the relier currently relies on: the one it accepted, then
    -- each successor it collects.
    credential_id           uuid        NOT NULL REFERENCES credentials (credential_id),
    purpose_code            text        NOT NULL CHECK (purpose_code ~ '^[A-Z][A-Z0-9_]*$'),
    claims                  text[]      NOT NULL CHECK (cardinality(claims) > 0),
    consent_artefact_digest bytea       NOT NULL CHECK (length(consent_artefact_digest) = 32),
    state                   text        NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'ENDED')),
    created_at              timestamptz NOT NULL DEFAULT now(),
    updated_at              timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT institution_reliances_one_per_lineage UNIQUE (relier_institution_id, issuer_institution_id, lineage_id),
    CONSTRAINT institution_reliances_not_self CHECK (relier_institution_id <> issuer_institution_id)
);
CREATE INDEX institution_reliances_lineage ON institution_reliances (issuer_institution_id, lineage_id) WHERE state = 'ACTIVE';

CREATE TABLE institution_change_notices (
    notice_id                 uuid        PRIMARY KEY,
    reliance_id               uuid        NOT NULL REFERENCES institution_reliances (reliance_id),
    tenant_id                 uuid        NOT NULL REFERENCES tenants (tenant_id),
    change_kind               text        NOT NULL CHECK (change_kind IN ('SUPERSEDED', 'SUSPENDED', 'REVOKED')),
    predecessor_credential_id uuid        NOT NULL REFERENCES credentials (credential_id),
    successor_credential_id   uuid        REFERENCES credentials (credential_id),
    state                     text        NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING', 'RELEASED', 'ACKNOWLEDGED')),
    nonce_digest              bytea       CHECK (nonce_digest IS NULL OR length(nonce_digest) = 32),
    created_at                timestamptz NOT NULL DEFAULT now(),
    released_at               timestamptz,
    acknowledged_at           timestamptz,
    updated_at                timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT institution_change_notices_once UNIQUE (reliance_id, predecessor_credential_id, change_kind),
    CONSTRAINT institution_change_notices_successor CHECK ((change_kind = 'SUPERSEDED') = (successor_credential_id IS NOT NULL)),
    CONSTRAINT institution_change_notices_released CHECK ((state = 'PENDING') = (released_at IS NULL AND acknowledged_at IS NULL)
        OR state = 'ACKNOWLEDGED')
);
CREATE INDEX institution_change_notices_tenant ON institution_change_notices (tenant_id, created_at);

CREATE TRIGGER trg_institution_reliances_updated_at BEFORE UPDATE ON institution_reliances
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();
CREATE TRIGGER trg_institution_change_notices_updated_at BEFORE UPDATE ON institution_change_notices
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

GRANT SELECT, INSERT, UPDATE ON institution_reliances, institution_change_notices TO ukyc_app;
REVOKE DELETE ON institution_reliances, institution_change_notices FROM ukyc_app;

COMMIT;
