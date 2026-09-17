-- Phase 1A foundation: shared helpers, append-only enforcement, tenancy.
--
-- Design references:
--   docs/phase-1/11-events-audit-data-model-cache.md §32.5, §33
--   docs/phase-1/10-state-machines.md §30.1 (Institution FSM)
--   docs/phase-1/01-overview-scope-principles.md §5.4 (tenancy model)
--
-- Roles come from scripts/db-bootstrap.sql and must exist before this runs.

BEGIN;

-- The Phase 0 placeholder existed only to prove the migration pipeline.
DROP TABLE IF EXISTS schema_migrations_placeholder;

-- ---------------------------------------------------------------- helpers

-- Keeps updated_at honest without every writer having to remember it.
CREATE OR REPLACE FUNCTION ukyc_set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;

-- Append-only enforcement.
--
-- Revoking UPDATE and DELETE from the runtime role is the primary control; this
-- trigger is the second layer, because it also fires for the owning role. An
-- owner can still disable the trigger, so tamper-evidence ultimately rests on
-- the hash chain and exported checkpoints, not on this alone
-- (docs/phase-1/14-threat-and-privacy-model.md TH-32).
CREATE OR REPLACE FUNCTION ukyc_reject_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION
    'table %.% is append-only; % is not permitted',
    TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP
    USING ERRCODE = 'restrict_violation',
          HINT = 'Record a new row instead of changing an existing one.';
END;
$$;

-- Attaches append-only protection to a table: statement-level triggers for
-- UPDATE, DELETE and TRUNCATE, plus the matching privilege revocation.
CREATE OR REPLACE FUNCTION ukyc_make_append_only(target regclass)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
  tbl text := target::text;
BEGIN
  EXECUTE format(
    'CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %s
       FOR EACH ROW EXECUTE FUNCTION ukyc_reject_mutation()',
    'trg_append_only_row_' || target::oid, tbl);

  EXECUTE format(
    'CREATE TRIGGER %I BEFORE TRUNCATE ON %s
       FOR EACH STATEMENT EXECUTE FUNCTION ukyc_reject_mutation()',
    'trg_append_only_trunc_' || target::oid, tbl);

  EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON %s FROM ukyc_app', tbl);
  EXECUTE format('GRANT SELECT, INSERT ON %s TO ukyc_app', tbl);
END;
$$;

-- ---------------------------------------------------------------- tenancy

-- A tenant is the operational and authentication boundary: API principals,
-- rate limits, audit chain. An institution is the legal trust principal. They
-- are separate columns so a Phase 5 group structure is additive, even though
-- Phase 1 keeps them one to one.
CREATE TABLE tenants (
    tenant_id    uuid PRIMARY KEY,
    kind         text        NOT NULL CHECK (kind IN ('INSTITUTION', 'PLATFORM')),
    status       text        NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'CLOSED')),
    display_name text        NOT NULL,
    version      integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE tenants IS
  'Operational isolation boundary. Exactly one PLATFORM tenant owns the trust registry and routing records and holds no customer data.';

-- Only one platform tenant may exist; everything that assumes "the platform"
-- would otherwise be ambiguous.
CREATE UNIQUE INDEX tenants_single_platform ON tenants ((kind)) WHERE kind = 'PLATFORM';

CREATE TABLE institutions (
    institution_id   uuid PRIMARY KEY,
    tenant_id        uuid        NOT NULL UNIQUE REFERENCES tenants (tenant_id),
    legal_entity_ref text        NOT NULL UNIQUE,
    display_name     text        NOT NULL,
    -- Mirrors the Institution FSM in docs/phase-1/10-state-machines.md §30.1.
    -- Story P1.1/S6 replaces this hand-written list with one generated from the
    -- Go transition tables, so the two cannot drift.
    state            text        NOT NULL CHECK (state IN (
                         'REGISTERED', 'PENDING_VERIFICATION', 'ACTIVE',
                         'SUSPENDED', 'REJECTED', 'REVOKED')),
    -- Capabilities are granted explicitly by governance. An ACTIVE tenant is
    -- not automatically a trusted issuer.
    can_issue        boolean     NOT NULL DEFAULT false,
    can_rely         boolean     NOT NULL DEFAULT false,
    environment      text        NOT NULL CHECK (environment IN ('dev', 'test', 'prod')),
    version          integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    activated_at     timestamptz,
    suspended_at     timestamptz,
    revoked_at       timestamptz
);

COMMENT ON COLUMN institutions.can_issue IS
  'Set by trust governance, not by the institution. Checked on every issuance path.';
COMMENT ON COLUMN institutions.environment IS
  'Credentials and keys are environment-tagged; a verifier rejects a mismatch (ADR-010, ADR-018).';

CREATE INDEX institutions_state ON institutions (state);

-- API credentials. The key itself is never stored: only a lookup prefix and an
-- Argon2id hash of the secret (docs/phase-1/08-consent-authorization-revocation.md §24.1).
CREATE TABLE api_principals (
    principal_id uuid PRIMARY KEY,
    tenant_id    uuid        NOT NULL REFERENCES tenants (tenant_id),
    label        text        NOT NULL,
    key_prefix   text        NOT NULL UNIQUE,
    key_hash     text        NOT NULL,
    roles        text[]      NOT NULL DEFAULT '{}',
    status       text        NOT NULL CHECK (status IN ('ACTIVE', 'ROTATING', 'REVOKED')),
    rotated_from uuid        REFERENCES api_principals (principal_id),
    version      integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz,
    last_used_at timestamptz,
    revoked_at   timestamptz,
    -- Roles are a closed set; a typo should fail at write time, not silently
    -- grant nothing or something unintended.
    CONSTRAINT api_principals_roles_known CHECK (
        roles <@ ARRAY['onboarding', 'reviewer', 'issuer_admin', 'relier',
                       'audit_reader', 'governance']::text[]
    )
);

CREATE INDEX api_principals_tenant ON api_principals (tenant_id) WHERE status = 'ACTIVE';

COMMENT ON COLUMN api_principals.key_hash IS
  'Argon2id hash of the API key secret. The plaintext key is shown once at creation and never stored.';

-- ---------------------------------------------------------------- triggers

CREATE TRIGGER trg_tenants_updated_at
    BEFORE UPDATE ON tenants
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

CREATE TRIGGER trg_institutions_updated_at
    BEFORE UPDATE ON institutions
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

CREATE TRIGGER trg_api_principals_updated_at
    BEFORE UPDATE ON api_principals
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

-- ---------------------------------------------------------------- privileges

-- The runtime role gets no schema-level rights; only the table privileges
-- granted explicitly below and by later migrations.
GRANT USAGE ON SCHEMA public TO ukyc_app;
GRANT USAGE ON SCHEMA public TO ukyc_verifier;
GRANT USAGE ON SCHEMA public TO ukyc_audit_reader;

GRANT SELECT, INSERT, UPDATE ON tenants TO ukyc_app;
GRANT SELECT, INSERT, UPDATE ON institutions TO ukyc_app;
GRANT SELECT, INSERT, UPDATE ON api_principals TO ukyc_app;

-- DELETE is withheld everywhere in Phase 1A. Nothing in the domain deletes a
-- row; lifecycles end in terminal states and retention ends in purge routines
-- that destroy keys rather than rows.
REVOKE DELETE ON tenants, institutions, api_principals FROM ukyc_app;

COMMIT;
