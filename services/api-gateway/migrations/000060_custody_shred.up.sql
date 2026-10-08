-- Phase 2B step 13 (product-owner decision, 2026-10-09: "you can delete the
-- not in use parts"): once a legacy record has been moved into its
-- institution's node, verified, and its grace period is over, uKYC's copy is
-- destroyed. Encrypted copies are crypto-shredded — their data key is
-- destroyed, so the ciphertext left in append-only rows is unreadable for
-- good; a legacy credential's plaintext signed bytes are removed and the row
-- says the institution holds it. Reads of a shredded record go to the
-- institution's node, which holds the verified copy.
BEGIN;

ALTER TABLE custody_migrations DROP CONSTRAINT custody_migrations_state_allowed;
ALTER TABLE custody_migrations ADD CONSTRAINT custody_migrations_state_allowed CHECK (state IN ('EXPORTED', 'VERIFIED',
    'IMPORTED', 'GRACE', 'SHRED_ELIGIBLE', 'SHREDDED', 'FAILED'));
ALTER TABLE custody_migrations ADD COLUMN shredded_at timestamptz;
ALTER TABLE custody_migrations ADD CONSTRAINT custody_migrations_shredded_when CHECK ((state = 'SHREDDED') = (shredded_at IS NOT NULL));

-- A credential stays immutable, with one exception: a migrated legacy
-- credential whose grace is over may give up its signed bytes and become
-- institution-held — nothing else about it changes.
CREATE OR REPLACE FUNCTION ukyc_credentials_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    shredding boolean := OLD.custody_mode = 'PLATFORM_LEGACY' AND NEW.custody_mode = 'INSTITUTION'
        AND OLD.signed_bytes IS NOT NULL AND NEW.signed_bytes IS NULL
        AND EXISTS (SELECT 1 FROM custody_migrations m
                     WHERE m.institution_id = OLD.institution_id AND m.object_kind = 'credential'
                       AND m.object_id = OLD.credential_id::text AND m.state = 'SHRED_ELIGIBLE'
                       AND m.source_digest = OLD.credential_digest);
BEGIN
    IF NOT shredding AND OLD.custody_mode IS DISTINCT FROM NEW.custody_mode THEN
        RAISE EXCEPTION 'credential % keeps its custody unless its migration is complete', OLD.credential_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF ROW(OLD.credential_id, OLD.tenant_id, OLD.institution_id, OLD.issuance_job_id, OLD.lineage_id, OLD.supersedes,
           OLD.block_id, OLD.block_version, OLD.session_id, OLD.decision_id, OLD.policy_version,
           CASE WHEN shredding THEN NULL ELSE OLD.signed_bytes END, OLD.signature, OLD.receipt, OLD.credential_digest,
           OLD.key_id, OLD.receipt_log_seq, OLD.status_list_id, OLD.status_index, OLD.valid_until, OLD.issued_at,
           OLD.holder_reference_id)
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
