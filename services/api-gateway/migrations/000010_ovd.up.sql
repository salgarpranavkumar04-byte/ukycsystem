-- Officially valid documents: the verification record, the raw material, and
-- the trust list their signatures are checked against.
--
-- Design references:
--   docs/phase-1/03-verification-ovd-evidence.md §12
--   docs/phase-1/10-state-machines.md §30.7 (record), §30.8 (material)
--   docs/phase-1/07-encryption.md §22.10 (retention and purge)

BEGIN;

-- ---------------------------------------------------------------- trust list

-- Keys trusted to sign source documents. A separate namespace from institution
-- signing keys: a key trusted to sign a driving licence is never trusted to sign
-- a credential, and the reverse (§12.5).
CREATE TABLE document_issuer_keys (
    key_id             text PRIMARY KEY,
    document_issuer_id text        NOT NULL,
    algorithm          text        NOT NULL CHECK (algorithm = 'Ed25519'),
    public_key         bytea       NOT NULL CHECK (length(public_key) = 32),
    state              text        NOT NULL CHECK (state IN ('ACTIVE', 'REVOKED')),
    -- A development issuer key must never verify a document in a production
    -- deployment, where the stand-in's published seed would make it forgeable.
    environment        text        NOT NULL CHECK (environment IN ('dev', 'test', 'prod')),
    created_at         timestamptz NOT NULL DEFAULT now(),
    revoked_at         timestamptz,

    CONSTRAINT document_issuer_keys_revoked_has_time CHECK ((state = 'REVOKED') = (revoked_at IS NOT NULL))
);

-- The runtime role reads the trust list and cannot write it. Deciding which
-- issuers are trusted is governance, not something the service that consumes
-- the list gets to change.
GRANT SELECT ON document_issuer_keys TO ukyc_app;

-- ---------------------------------------------------------------- raw material

CREATE TABLE raw_document_materials (
    material_id          uuid PRIMARY KEY,
    tenant_id            uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id       uuid        NOT NULL REFERENCES institutions (institution_id),
    session_id           uuid        NOT NULL REFERENCES verification_sessions (session_id),

    -- Where the ciphertext is. Never a plaintext path or a URL with credentials.
    blob_ref             text        NOT NULL CHECK (blob_ref <> ''),
    dek_id               text        NOT NULL REFERENCES wrapped_deks (dek_id),
    ciphertext_bytes     bigint      NOT NULL CHECK (ciphertext_bytes > 0),
    content_type         text        NOT NULL,

    -- Keyed digest of the plaintext: recognises the same upload twice without
    -- a digest that could be brute-forced back to a low-entropy document.
    material_digest_hmac bytea       NOT NULL CHECK (length(material_digest_hmac) = 32),

    state                text        NOT NULL,
    version              integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    retention_until      timestamptz,
    legal_hold_ref       text,
    purge_attempts       integer     NOT NULL DEFAULT 0 CHECK (purge_attempts >= 0),
    last_purge_error     text,
    purged_at            timestamptz,

    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),

    -- The natural key of a staged upload (§30.8).
    CONSTRAINT raw_document_materials_upload_unique UNIQUE (session_id, material_digest_hmac),
    CONSTRAINT raw_document_materials_hold_has_reference CHECK (
        state <> 'LEGAL_HOLD' OR legal_hold_ref IS NOT NULL
    ),
    CONSTRAINT raw_document_materials_purged_has_time CHECK ((state = 'PURGED') = (purged_at IS NOT NULL))
);

ALTER TABLE raw_document_materials ADD CONSTRAINT raw_document_materials_state_known CHECK (state IN ('LEGAL_HOLD', 'PURGED', 'PURGE_PENDING', 'RETAINED', 'STAGED_ENCRYPTED'));

CREATE INDEX raw_document_materials_purge ON raw_document_materials (updated_at)
    WHERE state = 'PURGE_PENDING';

CREATE TRIGGER trg_raw_document_materials_updated_at
    BEFORE UPDATE ON raw_document_materials
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

-- ---------------------------------------------------------------- OVD records

CREATE TABLE ovd_records (
    ovd_id                            uuid PRIMARY KEY,
    tenant_id                         uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id                    uuid        NOT NULL REFERENCES institutions (institution_id),
    session_id                        uuid        NOT NULL REFERENCES verification_sessions (session_id),

    source_type                       text        NOT NULL CHECK (source_type IN ('SIGNED_SOURCE_PULL', 'CUSTOMER_UPLOAD')),
    -- The provider class of the source, carried onto every evidence record
    -- derived from this document: an expiry check on a stand-in document is
    -- still stand-in evidence.
    source_provider_class             text        NOT NULL CHECK (source_provider_class IN ('STAND_IN', 'UNVALIDATED_MODEL', 'VALIDATED')),
    document_type                     text        NOT NULL CHECK (document_type IN (
                                          'PAN', 'PASSPORT', 'DRIVING_LICENCE', 'VOTER_ID',
                                          'AADHAAR_DERIVED', 'UTILITY_BILL', 'OTHER')),
    document_issuer_id                text,
    -- What the source called this document, for idempotent receipt.
    source_ref                        text        NOT NULL,

    -- Claim values live only inside this envelope (C2). The names beside it
    -- carry no values.
    normalised_claims_ct              bytea       NOT NULL,
    claims_dek_id                     text        NOT NULL REFERENCES wrapped_deks (dek_id),
    claim_names                       text[]      NOT NULL,

    -- Last four characters only (§12.3).
    document_number_masked            text        CHECK (document_number_masked IS NULL OR length(document_number_masked) <= 4),
    -- Institution-scoped keyed index: duplicate detection within one
    -- institution, and never comparable with another institution's.
    document_number_index             bytea       CHECK (document_number_index IS NULL OR length(document_number_index) = 32),
    document_number_index_key_version integer,
    document_expiry                   date,

    material_id                       uuid        REFERENCES raw_document_materials (material_id),

    state                             text        NOT NULL,
    version                           integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    verified_at                       timestamptz,
    created_at                        timestamptz NOT NULL DEFAULT now(),
    updated_at                        timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT ovd_records_source_unique UNIQUE (session_id, source_ref),
    CONSTRAINT ovd_records_signed_source_names_issuer CHECK (
        source_type <> 'SIGNED_SOURCE_PULL' OR document_issuer_id IS NOT NULL
    ),
    CONSTRAINT ovd_records_index_has_version CHECK (
        (document_number_index IS NULL) = (document_number_index_key_version IS NULL)
    ),
    CONSTRAINT ovd_records_verified_has_time CHECK (
        state NOT IN ('VERIFIED', 'EXPIRED', 'SOURCE_REVOKED', 'SUPERSEDED') OR verified_at IS NOT NULL
    )
);

ALTER TABLE ovd_records ADD CONSTRAINT ovd_records_state_known CHECK (state IN ('DISCARDED', 'EXPIRED', 'INCONCLUSIVE', 'RECEIVED', 'REJECTED', 'SOURCE_REVOKED', 'SUPERSEDED', 'VERIFIED', 'VERIFYING'));

CREATE INDEX ovd_records_session ON ovd_records (session_id);
CREATE INDEX ovd_records_document_index ON ovd_records (institution_id, document_number_index)
    WHERE document_number_index IS NOT NULL;
CREATE INDEX ovd_records_expiry ON ovd_records (document_expiry) WHERE state = 'VERIFIED';

CREATE TRIGGER trg_ovd_records_updated_at
    BEFORE UPDATE ON ovd_records
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

-- ---------------------------------------------------------------- privileges

GRANT SELECT, INSERT, UPDATE ON raw_document_materials TO ukyc_app;
GRANT SELECT, INSERT, UPDATE ON ovd_records TO ukyc_app;
REVOKE DELETE ON raw_document_materials, ovd_records FROM ukyc_app;

COMMIT;
