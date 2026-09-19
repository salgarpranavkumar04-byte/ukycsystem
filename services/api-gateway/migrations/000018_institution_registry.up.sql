-- Institutions through the trust registry.
--
-- Design references:
--   docs/phase-1/10-state-machines.md §30.1, §30.21
--   docs/phase-1/06-signatures-trust-registry-keys.md §21.4
--
-- An institution registered through the registry names the registry and the
-- entry that registered it, and its institution_admin key. Institutions
-- inserted directly (Phase 1A fixtures) name neither, and governance refuses
-- to act on them: their history is not in any log.

BEGIN;

ALTER TABLE institutions
    ADD COLUMN registry_id        text,
    ADD COLUMN registered_log_seq bigint CHECK (registered_log_seq IS NULL OR registered_log_seq > 0),
    -- The latest registry entry about this institution: the projection's
    -- position in the log.
    ADD COLUMN last_log_seq       bigint CHECK (last_log_seq IS NULL OR last_log_seq > 0),
    ADD COLUMN admin_key_id       text   CHECK (admin_key_id IS NULL OR admin_key_id <> ''),
    ADD COLUMN admin_public_key   bytea  CHECK (admin_public_key IS NULL OR length(admin_public_key) = 32);

-- The registering entry is appended last in its transaction (it is signed, and
-- nothing may fail after a signature), so registered_log_seq is filled in just
-- after the row is inserted, in the same transaction.
ALTER TABLE institutions ADD CONSTRAINT institutions_registry_fields_together CHECK (
    (registry_id IS NULL) = (admin_key_id IS NULL)
    AND (admin_key_id IS NULL) = (admin_public_key IS NULL)
    AND (registered_log_seq IS NULL OR registry_id IS NOT NULL)
);

-- Single-use challenges a new key signs to prove possession (§30.21). Only a
-- hash of the nonce is stored: the nonce itself is returned once.
CREATE TABLE registry_nonces (
    nonce_id       uuid PRIMARY KEY,
    tenant_id      uuid        NOT NULL REFERENCES tenants (tenant_id),
    registry_id    text        NOT NULL,
    institution_id uuid        NOT NULL REFERENCES institutions (institution_id),
    purpose        text        NOT NULL CHECK (purpose IN ('INSTITUTION_ADMIN_POP', 'KEY_REGISTRATION')),
    nonce_hash     bytea       NOT NULL UNIQUE CHECK (length(nonce_hash) = 32),
    state          text        NOT NULL,
    version        integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    expires_at     timestamptz NOT NULL,
    redeemed_at    timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT registry_nonces_redeemed_has_time CHECK ((state = 'REDEEMED') = (redeemed_at IS NOT NULL))
);

ALTER TABLE registry_nonces ADD CONSTRAINT registry_nonces_state_known CHECK (state IN ('EXPIRED', 'ISSUED', 'REDEEMED', 'REVOKED'));

CREATE INDEX registry_nonces_institution ON registry_nonces (institution_id) WHERE state = 'ISSUED';

CREATE TRIGGER trg_registry_nonces_updated_at
    BEFORE UPDATE ON registry_nonces
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

GRANT SELECT, INSERT, UPDATE ON registry_nonces TO ukyc_app;

COMMIT;
