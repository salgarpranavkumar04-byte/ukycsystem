-- The holder reference a credential is bound to (Phase 1B, Sprint 1.5 batch 8).
--
-- Design references:
--   docs/phase-1/10-state-machines.md §30.10 (a revoked reference revokes the
--     credentials bound to it; a closed block's reference is kept until its
--     credentials end), §30.12 (assembly binds the block's ACTIVE reference)
--   docs/phase-1/04-credential-and-presentation.md §14.2 (holder_binding)

BEGIN;

ALTER TABLE issuance_jobs ADD COLUMN holder_reference_id uuid REFERENCES holder_biometric_references (reference_id);
ALTER TABLE credentials ADD COLUMN holder_reference_id uuid REFERENCES holder_biometric_references (reference_id);

CREATE INDEX credentials_by_holder_reference ON credentials (holder_reference_id) WHERE holder_reference_id IS NOT NULL;

-- K1 (invariant I1), now with the binding: a credential carries exactly the
-- reference its job bound.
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

-- K2, now with the binding: it is part of why the credential was issued.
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

COMMIT;
