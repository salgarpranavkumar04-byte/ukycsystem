-- An institution's own relationship to a uKYC anchor, from a reuse it
-- accepted (Phase 2B, ADR-029/030). The relationship_ref is pairwise: it is
-- the only identifier the institution is given, it means nothing to anyone
-- else, and the anchor behind it never leaves uKYC.
BEGIN;

CREATE TABLE anchor_relationships (
    relationship_ref  text        PRIMARY KEY CHECK (relationship_ref ~ '^rel_[0-9a-f-]{36}$'),
    anchor_id         uuid        NOT NULL REFERENCES identity_anchors (anchor_id),
    institution_id    uuid        NOT NULL REFERENCES institutions (institution_id),
    tenant_id         uuid        NOT NULL REFERENCES tenants (tenant_id),
    reuse_request_id  uuid        NOT NULL REFERENCES reuse_requests (request_id),
    created_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT anchor_relationships_one_per_institution UNIQUE (anchor_id, institution_id)
);

GRANT SELECT, INSERT ON anchor_relationships TO ukyc_app;
REVOKE DELETE ON anchor_relationships FROM ukyc_app;

COMMIT;
