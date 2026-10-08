-- Phase 2B: moving an institution's PLATFORM_LEGACY records into its own node.
-- Each object is exported from uKYC's database, its digest checked against the
-- digest uKYC recorded, imported into the institution's node, read back and
-- checked again, and then held in a grace period during which the legacy copy
-- stays readable. Nothing here deletes or rewrites a historical record;
-- SHRED_ELIGIBLE only says the grace period is over.
BEGIN;

CREATE TABLE custody_migrations (
    institution_id uuid        NOT NULL REFERENCES institutions (institution_id),
    object_kind    text        NOT NULL,
    object_id      text        NOT NULL,
    source_digest  bytea       NOT NULL CHECK (length(source_digest) = 32),
    state          text        NOT NULL,
    grace_until    timestamptz,
    last_error     text,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (institution_id, object_kind, object_id),
    CONSTRAINT custody_migrations_state_allowed CHECK (state IN ('EXPORTED', 'VERIFIED', 'IMPORTED', 'GRACE',
        'SHRED_ELIGIBLE', 'FAILED')),
    CONSTRAINT custody_migrations_grace_has_end CHECK (state NOT IN ('GRACE', 'SHRED_ELIGIBLE') OR grace_until IS NOT NULL)
);

CREATE TRIGGER trg_custody_migrations_updated_at BEFORE UPDATE ON custody_migrations
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

GRANT SELECT, INSERT, UPDATE ON custody_migrations TO ukyc_app;
REVOKE DELETE ON custody_migrations FROM ukyc_app;

COMMIT;
