-- Institution signing keys, as a projection of the trust registry.
--
-- Design references:
--   docs/phase-1/10-state-machines.md §30.2
--   docs/phase-1/06-signatures-trust-registry-keys.md §21.2 (signing key record), §21.4, §26.1
--
-- Every row here is rebuilt from KEY_* registry entries (trust.ProjectKeys),
-- and its log positions are what verification uses: whether a signature was
-- made while its key was ACTIVE is a comparison of log_seqs, never of clocks.
-- An institution's institution_admin key is not here: it is registered with
-- the institution itself (INSTITUTION_REGISTERED) and lives on that row.

BEGIN;

CREATE TABLE signing_keys (
    -- Derived from (registry_id, key_id), so a retried registration names the
    -- same row.
    signing_key_id            uuid PRIMARY KEY,
    tenant_id                 uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id            uuid        NOT NULL REFERENCES institutions (institution_id),
    registry_id               text        NOT NULL,
    -- Key ids appear in URLs (GET /api/v1/trust/keys/{key_id}), so they are
    -- path-safe.
    key_id                    text        NOT NULL CHECK (key_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
    purpose                   text        NOT NULL CHECK (purpose IN ('credential_signing', 'status_signing')),
    alg                       text        NOT NULL CHECK (alg = 'Ed25519'),
    public_key                bytea       NOT NULL CHECK (length(public_key) = 32),
    environment               text        NOT NULL CHECK (environment IN ('dev', 'test', 'prod')),
    state                     text        NOT NULL,
    version                   integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    previous_key_id           text,
    successor_key_id          text,
    -- Informational wall-clock bound the institution declared (§21.2).
    valid_until               timestamptz NOT NULL,
    revocation_reason         text CHECK (revocation_reason IN
                                  ('SUPERSEDED', 'COMPROMISED', 'INSTITUTION_REVOKED', 'ADMINISTRATIVE')),
    compromised_since_log_seq bigint CHECK (compromised_since_log_seq IS NULL OR compromised_since_log_seq > 0),
    -- Authoritative ordering. The registering entry is appended last in its
    -- transaction, so these are filled in just after, in the same transaction.
    registered_log_seq        bigint CHECK (registered_log_seq IS NULL OR registered_log_seq > 0),
    activated_log_seq         bigint CHECK (activated_log_seq IS NULL OR activated_log_seq > 0),
    retiring_log_seq          bigint CHECK (retiring_log_seq IS NULL OR retiring_log_seq > 0),
    retired_log_seq           bigint CHECK (retired_log_seq IS NULL OR retired_log_seq > 0),
    rejected_log_seq          bigint CHECK (rejected_log_seq IS NULL OR rejected_log_seq > 0),
    revoked_log_seq           bigint CHECK (revoked_log_seq IS NULL OR revoked_log_seq > 0),
    last_log_seq              bigint CHECK (last_log_seq IS NULL OR last_log_seq > 0),
    retiring_at               timestamptz,
    revoked_at                timestamptz,
    created_at                timestamptz NOT NULL DEFAULT now(),
    updated_at                timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT signing_keys_key_id_unique UNIQUE (registry_id, key_id),
    -- One key, one purpose: the same public key may not be registered twice,
    -- whatever the purpose, or purpose separation means nothing.
    CONSTRAINT signing_keys_public_key_unique UNIQUE (registry_id, public_key),
    CONSTRAINT signing_keys_revoked_has_reason CHECK ((state = 'REVOKED') = (revocation_reason IS NOT NULL)),
    CONSTRAINT signing_keys_compromise_has_position CHECK (
        (revocation_reason IS NOT DISTINCT FROM 'COMPROMISED') = (compromised_since_log_seq IS NOT NULL)),
    CONSTRAINT signing_keys_retiring_has_time CHECK (
        state NOT IN ('RETIRING', 'RETIRED') OR (retiring_at IS NOT NULL AND successor_key_id IS NOT NULL)),
    CONSTRAINT signing_keys_not_its_own_predecessor CHECK (previous_key_id IS DISTINCT FROM key_id)
);

ALTER TABLE signing_keys ADD CONSTRAINT signing_keys_state_known CHECK (state IN (
    'ACTIVE', 'REGISTERED', 'REJECTED', 'RETIRED', 'RETIRING', 'REVOKED'));

-- At most one ACTIVE key per institution and purpose. Activation retires the
-- predecessor first, in the same transaction; this makes the order mandatory.
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys (institution_id, purpose) WHERE state = 'ACTIVE';

-- The retirement sweep's queue.
CREATE INDEX signing_keys_retiring ON signing_keys (registry_id, retiring_at) WHERE state = 'RETIRING';

CREATE TRIGGER trg_signing_keys_updated_at
    BEFORE UPDATE ON signing_keys
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

GRANT SELECT, INSERT, UPDATE ON signing_keys TO ukyc_app;
-- Public within a deployment, like the registry it is projected from.
GRANT SELECT ON signing_keys TO ukyc_verifier, ukyc_audit_reader;

COMMIT;
