-- The reuse protocol as specified (Phase 2B, ADR-030).
--
-- An issuing institution's verification attestation is kept by the
-- institution; uKYC records its digest beside the credential. A reuse request
-- records everything the relier and the issuer's store will check: the exact
-- document reused, the fresh control document, the fresh capture, the nonce,
-- the one-time key, and the expiry — and the anchor it resolved, which never
-- leaves uKYC.

BEGIN;

ALTER TABLE credentials
    ADD COLUMN attestation_digest bytea CHECK (attestation_digest IS NULL OR length(attestation_digest) = 32);

ALTER TABLE reuse_requests
    ADD COLUMN anchor_id               uuid REFERENCES identity_anchors (anchor_id),
    ADD COLUMN issuer_institution_id   uuid REFERENCES institutions (institution_id),
    ADD COLUMN control_document_digest bytea CHECK (control_document_digest IS NULL OR length(control_document_digest) = 32),
    ADD COLUMN capture_ref             text,
    ADD COLUMN capture_digest          bytea CHECK (capture_digest IS NULL OR length(capture_digest) = 32),
    ADD COLUMN nonce_digest            bytea CHECK (nonce_digest IS NULL OR length(nonce_digest) = 32),
    ADD COLUMN recipient_key           text,
    ADD COLUMN liveness                text CHECK (liveness IS NULL OR liveness IN ('PASS', 'FAIL', 'UNKNOWN')),
    ADD COLUMN face_match              text CHECK (face_match IS NULL OR face_match IN ('PASS', 'FAIL', 'UNKNOWN')),
    ADD COLUMN expires_at              timestamptz,
    -- The document reused is the one the issuer verified, which need not be
    -- the one the relier pulled to prove control today.
    ALTER COLUMN source_document_digest DROP NOT NULL;

-- One nonce, one request: a relier cannot replay its own.
CREATE UNIQUE INDEX reuse_requests_nonce ON reuse_requests (relier_institution_id, nonce_digest)
    WHERE nonce_digest IS NOT NULL;

ALTER TABLE reuse_requests DROP CONSTRAINT reuse_requests_outcome_allowed;
ALTER TABLE reuse_requests ADD CONSTRAINT reuse_requests_outcome_allowed
    CHECK (outcome IN ('RELEASED', 'NO_ELIGIBLE_VERIFICATION', 'REFUSED', 'ACCEPTED', 'REJECTED'));
ALTER TABLE reuse_requests DROP CONSTRAINT reuse_requests_released_names_credential;
ALTER TABLE reuse_requests ADD CONSTRAINT reuse_requests_released_names_credential
    CHECK ((outcome IN ('RELEASED', 'ACCEPTED', 'REJECTED')) = (credential_id IS NOT NULL));

COMMIT;
