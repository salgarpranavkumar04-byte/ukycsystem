-- An institution node's own database (Phase 2B). One of these exists per
-- institution — ukyc_inst_apex, ukyc_inst_nova — each owned by that
-- institution's own role, with no connect right for anyone else.
--
-- The institution is the source of truth for its customers and their KYC data:
-- the government-signed documents it verified, their claims, the credentials
-- it issued and their openings, its verification attestations, and the videos
-- it recorded. Every content column is encrypted under the node's own key; a
-- digest column, where there is one, is a plain SHA-256 a relier can recompute.
BEGIN;

CREATE TABLE inst_customers (
    customer_id      uuid        PRIMARY KEY,
    -- The institution's own reference for its customer (CIF, app user id).
    customer_ref     text        NOT NULL UNIQUE,
    -- The institution's pairwise link into uKYC: its own block, or the
    -- relationship reference a reuse acceptance returned. Never an anchor.
    ukyc_block_id    uuid,
    ukyc_relationship_ref text,
    status           text        NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'CLOSED')),
    created_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE inst_accounts (
    account_id   uuid        PRIMARY KEY,
    customer_id  uuid        NOT NULL REFERENCES inst_customers (customer_id),
    product      text        NOT NULL,
    status       text        NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'CLOSED')),
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE inst_kyc_records (
    kyc_record_id    uuid        PRIMARY KEY,
    customer_id      uuid        REFERENCES inst_customers (customer_id),
    kind             text        NOT NULL CHECK (kind IN ('INITIAL', 'REUSE')),
    ukyc_session_id  uuid,
    ukyc_block_id    uuid,
    credential_id    uuid,
    reuse_request_id uuid,
    result           text        NOT NULL CHECK (result IN ('VERIFIED', 'REJECTED', 'ACCEPTED')),
    -- Evidence detail, reuse verification results: encrypted.
    detail_ct        bytea,
    created_at       timestamptz NOT NULL DEFAULT now()
);

-- One table per kind of object uKYC hands the institution. object_id is the id
-- the kind is keyed by (document id, block:version, credential id).
CREATE TABLE inst_documents (
    object_id              text        PRIMARY KEY,
    content_ct             bytea       NOT NULL,
    -- SHA-256 of exactly what the government signed.
    source_document_digest bytea       NOT NULL CHECK (length(source_document_digest) = 32),
    document_issuer_key_id text        NOT NULL,
    created_at             timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX inst_documents_digest ON inst_documents (source_document_digest);

CREATE TABLE inst_document_claims (
    object_id  text PRIMARY KEY, content_ct bytea NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE inst_block_claims (
    object_id  text PRIMARY KEY, content_ct bytea NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE inst_credentials (
    object_id         text PRIMARY KEY, content_ct bytea NOT NULL,
    credential_digest bytea NOT NULL CHECK (length(credential_digest) = 32),
    created_at        timestamptz NOT NULL DEFAULT now());
CREATE TABLE inst_credential_openings (
    object_id  text PRIMARY KEY, content_ct bytea NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE inst_verification_attestations (
    object_id          text PRIMARY KEY, content_ct bytea NOT NULL,
    attestation_digest bytea NOT NULL CHECK (length(attestation_digest) = 32),
    created_at         timestamptz NOT NULL DEFAULT now());

-- Videos live in the node's own storage; the database names them.
CREATE TABLE inst_captures (
    capture_ref    text        PRIMARY KEY,
    capture_digest bytea       NOT NULL CHECK (length(capture_digest) = 32),
    storage_path   text        NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);

-- A read grant is single use and short-lived; only its hash is kept.
CREATE TABLE inst_capture_grants (
    token_digest bytea       PRIMARY KEY CHECK (length(token_digest) = 32),
    capture_ref  text        NOT NULL REFERENCES inst_captures (capture_ref),
    expires_at   timestamptz NOT NULL,
    used_at      timestamptz
);

-- Every release nonce the institution has honoured: a replay is refused.
CREATE TABLE inst_release_nonces (
    nonce      text        PRIMARY KEY,
    used_at    timestamptz NOT NULL DEFAULT now()
);

COMMIT;
