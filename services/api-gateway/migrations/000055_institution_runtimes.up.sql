-- Institution runtimes (Phase 2B, institution nodes).
--
-- Every institution's data lives in its own institution node: its own
-- PostgreSQL database and role, its own storage, cache namespace, key
-- namespace and mTLS identity. The control plane records where the node is
-- and how far its provisioning has got — never a credential. db_ref and the
-- other *_ref columns name where a secret lives (a file, a vault path), not the
-- secret.
BEGIN;

CREATE TABLE institution_runtimes (
    institution_id        uuid        PRIMARY KEY REFERENCES institutions (institution_id),
    tenant_id             uuid        NOT NULL REFERENCES tenants (tenant_id),
    node_id               text        NOT NULL UNIQUE CHECK (node_id ~ '^node-[a-z0-9-]{1,48}$'),
    slug                  text        NOT NULL UNIQUE CHECK (slug ~ '^[a-z][a-z0-9_]{1,31}$'),
    node_endpoint         text        CHECK (node_endpoint IS NULL OR node_endpoint ~ '^https://'),
    node_cert_fingerprint bytea       CHECK (node_cert_fingerprint IS NULL OR length(node_cert_fingerprint) = 32),
    db_ref                text,
    storage_ref           text,
    cache_namespace       text,
    key_namespace         text,
    tier                  text        NOT NULL DEFAULT 'POOLED',
    state                 text        NOT NULL,
    last_error            text,
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT institution_runtimes_tier_allowed CHECK (tier IN ('POOLED', 'DEDICATED')),
    CONSTRAINT institution_runtimes_state_allowed CHECK (state IN ('PROVISIONING', 'DATABASE_READY', 'STORAGE_READY',
        'CACHE_READY', 'KEYS_READY', 'SERVICES_READY', 'FAILED', 'ACTIVE', 'SUSPENDED', 'DECOMMISSIONING',
        'DECOMMISSIONED')),
    -- A secret is referenced, never stored: a ref is a scheme and a path.
    CONSTRAINT institution_runtimes_refs_are_refs CHECK (
        (db_ref IS NULL OR db_ref ~ '^(file|vault):') AND (key_namespace IS NULL OR key_namespace ~ '^(file|vault):'))
);

CREATE TRIGGER trg_institution_runtimes_updated_at BEFORE UPDATE ON institution_runtimes
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

GRANT SELECT, INSERT, UPDATE ON institution_runtimes TO ukyc_app;
REVOKE DELETE ON institution_runtimes FROM ukyc_app;

COMMIT;
