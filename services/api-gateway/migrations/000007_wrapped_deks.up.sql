-- Wrapped data-encryption keys.
--
-- Design reference: docs/phase-1/07-encryption.md §22.4, §22.8.
--
-- One row per data key. The key itself is stored only as ciphertext under the
-- owning institution's KEK; the KEK never reaches this database, and a dump of
-- this table on its own decrypts nothing.

BEGIN;

CREATE TABLE wrapped_deks (
    dek_id               text PRIMARY KEY,
    owner_institution_id uuid        NOT NULL REFERENCES institutions (institution_id),
    purpose              text        NOT NULL CHECK (purpose IN
                             ('pii', 'biometric', 'document', 'biometric_ephemeral')),

    -- Reference only. The KEK version is not part of the data AAD, so rewrapping
    -- under a new version leaves every ciphertext valid (§22.4).
    kek_id               text        NOT NULL,
    kek_version          integer     NOT NULL CHECK (kek_version > 0),

    wrap_alg             text        NOT NULL DEFAULT 'A256GCM' CHECK (wrap_alg = 'A256GCM'),
    wrap_nonce           bytea       NOT NULL,
    wrapped_key          bytea       NOT NULL,

    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    -- Crypto-shredding: set when the key is destroyed, and wrapped_key is
    -- emptied at the same moment. Once it is gone, every value under this key
    -- is unrecoverable — including from backups, which is the point.
    destroyed_at         timestamptz,

    CONSTRAINT wrapped_deks_destroyed_is_empty CHECK (
        destroyed_at IS NULL OR length(wrapped_key) = 0
    )
);

CREATE INDEX wrapped_deks_rotation ON wrapped_deks (owner_institution_id, purpose, kek_version)
    WHERE destroyed_at IS NULL;

COMMENT ON TABLE wrapped_deks IS
  'Data keys wrapped under institution KEKs. Rotation rewraps these rows only; no ciphertext is re-encrypted (§22.8).';

-- The runtime role wraps, rewraps and shreds. It never deletes: a destroyed key
-- leaves its row behind so that "this data existed and its key was destroyed"
-- stays answerable.
GRANT SELECT, INSERT, UPDATE ON wrapped_deks TO ukyc_app;
REVOKE DELETE ON wrapped_deks FROM ukyc_app;

CREATE TRIGGER trg_wrapped_deks_updated_at
    BEFORE UPDATE ON wrapped_deks
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

COMMIT;
