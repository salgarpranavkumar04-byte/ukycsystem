-- Phase 2B (gate 2B): in institution custody uKYC keeps no full credential.
-- An issuance job assembled and signed the credential, so it held the signed
-- bytes and the signature; once the credential is handed to the issuing
-- institution and recorded, the job keeps the credential's claim names (what
-- a KYC change needs to know which credentials it touches — names, never
-- values) and lets the bytes and signature go. Platform-custody jobs are
-- unchanged.
BEGIN;
ALTER TABLE issuance_jobs
    ADD COLUMN handed_off_at timestamptz,
    ADD COLUMN claim_names text[];

ALTER TABLE issuance_jobs DROP CONSTRAINT issuance_jobs_assembled_complete;
ALTER TABLE issuance_jobs ADD CONSTRAINT issuance_jobs_assembled_complete CHECK (
    state IN ('REQUESTED', 'CANCELLED', 'FAILED')
    OR (credential_id IS NOT NULL AND lineage_id IS NOT NULL AND key_id IS NOT NULL
        AND (signing_object IS NOT NULL OR handed_off_at IS NOT NULL)
        AND credential_digest IS NOT NULL AND status_list_id IS NOT NULL AND status_index IS NOT NULL
        AND valid_until IS NOT NULL));
ALTER TABLE issuance_jobs DROP CONSTRAINT issuance_jobs_signed_has_signature;
ALTER TABLE issuance_jobs ADD CONSTRAINT issuance_jobs_signed_has_signature CHECK (
    state NOT IN ('RECEIPT_PENDING', 'COMPLETED') OR signature IS NOT NULL OR handed_off_at IS NOT NULL);
-- Only a completed job hands off, and then it keeps nothing of the credential
-- but its names.
ALTER TABLE issuance_jobs ADD CONSTRAINT issuance_jobs_handoff_keeps_nothing CHECK (
    handed_off_at IS NULL
    OR (state = 'COMPLETED' AND signing_object IS NULL AND signature IS NULL AND claim_names IS NOT NULL));
COMMIT;
