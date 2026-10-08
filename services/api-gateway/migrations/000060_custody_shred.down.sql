-- Shredding cannot be undone; this restores the schema, not the data.
BEGIN;
CREATE OR REPLACE FUNCTION ukyc_credentials_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF ROW(OLD.credential_id, OLD.tenant_id, OLD.institution_id, OLD.issuance_job_id, OLD.lineage_id, OLD.supersedes,
           OLD.block_id, OLD.block_version, OLD.session_id, OLD.decision_id, OLD.policy_version,
           OLD.signed_bytes, OLD.signature, OLD.receipt, OLD.credential_digest, OLD.key_id, OLD.receipt_log_seq,
           OLD.status_list_id, OLD.status_index, OLD.valid_until, OLD.issued_at, OLD.holder_reference_id)
       IS DISTINCT FROM
       ROW(NEW.credential_id, NEW.tenant_id, NEW.institution_id, NEW.issuance_job_id, NEW.lineage_id, NEW.supersedes,
           NEW.block_id, NEW.block_version, NEW.session_id, NEW.decision_id, NEW.policy_version,
           NEW.signed_bytes, NEW.signature, NEW.receipt, NEW.credential_digest, NEW.key_id, NEW.receipt_log_seq,
           NEW.status_list_id, NEW.status_index, NEW.valid_until, NEW.issued_at, NEW.holder_reference_id)
    THEN
        RAISE EXCEPTION 'credential % is immutable: only its status may change', OLD.credential_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;
ALTER TABLE custody_migrations DROP CONSTRAINT custody_migrations_shredded_when;
ALTER TABLE custody_migrations DROP COLUMN shredded_at;
ALTER TABLE custody_migrations DROP CONSTRAINT custody_migrations_state_allowed;
ALTER TABLE custody_migrations ADD CONSTRAINT custody_migrations_state_allowed CHECK (state IN ('EXPORTED', 'VERIFIED',
    'IMPORTED', 'GRACE', 'SHRED_ELIGIBLE', 'FAILED'));
COMMIT;
