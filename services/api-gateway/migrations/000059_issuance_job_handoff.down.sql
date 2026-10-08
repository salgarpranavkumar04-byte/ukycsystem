BEGIN;
ALTER TABLE issuance_jobs DROP CONSTRAINT issuance_jobs_handoff_keeps_nothing;
ALTER TABLE issuance_jobs DROP CONSTRAINT issuance_jobs_signed_has_signature;
ALTER TABLE issuance_jobs ADD CONSTRAINT issuance_jobs_signed_has_signature CHECK (
    state NOT IN ('RECEIPT_PENDING', 'COMPLETED') OR signature IS NOT NULL);
ALTER TABLE issuance_jobs DROP CONSTRAINT issuance_jobs_assembled_complete;
ALTER TABLE issuance_jobs ADD CONSTRAINT issuance_jobs_assembled_complete CHECK (
    state IN ('REQUESTED', 'CANCELLED', 'FAILED')
    OR (credential_id IS NOT NULL AND lineage_id IS NOT NULL AND key_id IS NOT NULL AND signing_object IS NOT NULL
        AND credential_digest IS NOT NULL AND status_list_id IS NOT NULL AND status_index IS NOT NULL
        AND valid_until IS NOT NULL));
ALTER TABLE issuance_jobs DROP COLUMN handed_off_at, DROP COLUMN claim_names;
COMMIT;
