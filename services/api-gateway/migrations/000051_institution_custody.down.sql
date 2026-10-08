BEGIN;
CREATE OR REPLACE FUNCTION ukyc_credentials_from_a_receipted_job()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    job issuance_jobs%ROWTYPE;
BEGIN
    SELECT * INTO job FROM issuance_jobs WHERE issuance_job_id = NEW.issuance_job_id FOR UPDATE;
    IF NOT FOUND OR job.state <> 'RECEIPT_PENDING' THEN
        RAISE EXCEPTION 'credential % has no issuance job awaiting completion', NEW.credential_id
            USING ERRCODE = 'check_violation', CONSTRAINT = 'credentials_from_a_receipted_job';
    END IF;
    IF job.credential_id IS DISTINCT FROM NEW.credential_id
       OR job.signing_object IS DISTINCT FROM NEW.signed_bytes
       OR job.credential_digest IS DISTINCT FROM NEW.credential_digest
       OR job.signature IS DISTINCT FROM NEW.signature
       OR job.key_id IS DISTINCT FROM NEW.key_id
       OR job.status_list_id IS DISTINCT FROM NEW.status_list_id
       OR job.status_index IS DISTINCT FROM NEW.status_index
       OR job.tenant_id IS DISTINCT FROM NEW.tenant_id
       OR job.block_id IS DISTINCT FROM NEW.block_id
       OR job.block_version IS DISTINCT FROM NEW.block_version
       OR job.holder_reference_id IS DISTINCT FROM NEW.holder_reference_id
       OR NEW.receipt IS NULL
    THEN
        RAISE EXCEPTION 'credential % does not match its issuance job', NEW.credential_id
            USING ERRCODE = 'check_violation', CONSTRAINT = 'credentials_from_a_receipted_job';
    END IF;
    RETURN NEW;
END;
$$;

ALTER TABLE credentials DROP CONSTRAINT credentials_legacy_holds_bytes, DROP CONSTRAINT credentials_custody_holds_nothing,
    DROP CONSTRAINT credentials_custody_mode_allowed, DROP COLUMN custody_mode;
ALTER TABLE identity_block_versions DROP CONSTRAINT identity_block_versions_legacy_holds_claims,
    DROP CONSTRAINT identity_block_versions_custody_holds_nothing, DROP CONSTRAINT identity_block_versions_custody_mode_allowed,
    DROP COLUMN version_digest, DROP COLUMN source_document_digests, DROP COLUMN custody_mode;
ALTER TABLE ovd_records DROP CONSTRAINT ovd_records_legacy_holds_claims, DROP CONSTRAINT ovd_records_custody_holds_nothing,
    DROP CONSTRAINT ovd_records_custody_mode_allowed, DROP COLUMN custody_mode;
COMMIT;
