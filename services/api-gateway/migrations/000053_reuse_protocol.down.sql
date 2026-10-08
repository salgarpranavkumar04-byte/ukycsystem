BEGIN;
ALTER TABLE reuse_requests DROP CONSTRAINT reuse_requests_released_names_credential;
ALTER TABLE reuse_requests ADD CONSTRAINT reuse_requests_released_names_credential
    CHECK ((outcome = 'RELEASED') = (credential_id IS NOT NULL));
ALTER TABLE reuse_requests DROP CONSTRAINT reuse_requests_outcome_allowed;
ALTER TABLE reuse_requests ADD CONSTRAINT reuse_requests_outcome_allowed
    CHECK (outcome IN ('RELEASED', 'NO_ELIGIBLE_VERIFICATION', 'REFUSED'));
DROP INDEX reuse_requests_nonce;
ALTER TABLE reuse_requests DROP COLUMN expires_at, DROP COLUMN face_match,
    DROP COLUMN liveness, DROP COLUMN recipient_key, DROP COLUMN nonce_digest, DROP COLUMN capture_digest,
    DROP COLUMN capture_ref, DROP COLUMN control_document_digest, DROP COLUMN issuer_institution_id, DROP COLUMN anchor_id;
ALTER TABLE credentials DROP COLUMN attestation_digest;
COMMIT;
