-- Institution custody (Phase 2B steps 3–7, ADR-028).
--
-- A row now says who holds what it describes. PLATFORM_LEGACY rows are what
-- Phase 1 and 2 wrote, and stay readable. INSTITUTION rows describe something
-- the institution holds: the database refuses to store the claim values, the
-- raw material or the credential bytes alongside them, so "uKYC keeps none of
-- it" is a constraint, not a convention.

BEGIN;

ALTER TABLE ovd_records
    ADD COLUMN custody_mode text NOT NULL DEFAULT 'PLATFORM_LEGACY',
    ALTER COLUMN normalised_claims_ct DROP NOT NULL,
    ALTER COLUMN claims_dek_id DROP NOT NULL,
    ADD CONSTRAINT ovd_records_custody_mode_allowed CHECK (custody_mode IN ('PLATFORM_LEGACY', 'INSTITUTION')),
    ADD CONSTRAINT ovd_records_custody_holds_nothing CHECK (
        custody_mode <> 'INSTITUTION' OR (normalised_claims_ct IS NULL AND claims_dek_id IS NULL AND material_id IS NULL)),
    ADD CONSTRAINT ovd_records_legacy_holds_claims CHECK (
        custody_mode <> 'PLATFORM_LEGACY' OR (normalised_claims_ct IS NOT NULL AND claims_dek_id IS NOT NULL));

-- A block version in institution custody is an anchor: fingerprints, digests,
-- references and the digest over all of them.
ALTER TABLE identity_block_versions
    ADD COLUMN custody_mode text NOT NULL DEFAULT 'PLATFORM_LEGACY',
    ADD COLUMN source_document_digests bytea[],
    ADD COLUMN version_digest bytea CHECK (version_digest IS NULL OR length(version_digest) = 32),
    ALTER COLUMN claims_ct DROP NOT NULL,
    ALTER COLUMN claims_dek_id DROP NOT NULL,
    ADD CONSTRAINT identity_block_versions_custody_mode_allowed CHECK (custody_mode IN ('PLATFORM_LEGACY', 'INSTITUTION')),
    ADD CONSTRAINT identity_block_versions_custody_holds_nothing CHECK (
        custody_mode <> 'INSTITUTION' OR (claims_ct IS NULL AND claims_dek_id IS NULL AND version_digest IS NOT NULL)),
    ADD CONSTRAINT identity_block_versions_legacy_holds_claims CHECK (
        custody_mode <> 'PLATFORM_LEGACY' OR (claims_ct IS NOT NULL AND claims_dek_id IS NOT NULL));

-- A credential in institution custody: uKYC keeps its digest, key, receipt,
-- status and lineage; the signed bytes are the issuer's.
ALTER TABLE credentials
    ADD COLUMN custody_mode text NOT NULL DEFAULT 'PLATFORM_LEGACY',
    ALTER COLUMN signed_bytes DROP NOT NULL,
    ADD CONSTRAINT credentials_custody_mode_allowed CHECK (custody_mode IN ('PLATFORM_LEGACY', 'INSTITUTION')),
    ADD CONSTRAINT credentials_custody_holds_nothing CHECK (custody_mode <> 'INSTITUTION' OR signed_bytes IS NULL),
    ADD CONSTRAINT credentials_legacy_holds_bytes CHECK (custody_mode <> 'PLATFORM_LEGACY' OR signed_bytes IS NOT NULL);

-- K1, for both custodies: a credential row still exists only as the
-- completion of a receipted job, matched field by field.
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
       -- In institution custody the credential row holds no bytes: it matches
       -- its job by digest, and the signed bytes are the issuer's.
       OR (NEW.custody_mode = 'PLATFORM_LEGACY' AND job.signing_object IS DISTINCT FROM NEW.signed_bytes)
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

COMMIT;
