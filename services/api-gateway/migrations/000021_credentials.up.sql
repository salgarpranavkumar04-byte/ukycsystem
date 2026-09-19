-- Credential issuance and status (Phase 1B, Sprint 1.5).
--
-- Design references:
--   docs/phase-1/04-credential-and-presentation.md §14
--   docs/phase-1/08-consent-authorization-revocation.md §25.2
--   docs/phase-1/10-state-machines.md §30.12, §30.13
--   docs/phase-1/11-events-audit-data-model-cache.md §33 (K1, K2)
--
-- Two records make one credential. The credentials row is Bank A's
-- IssuerCredentialRecord: it names the block, session and decision behind the
-- credential, and never leaves Bank A. Its signed_bytes, signature and receipt
-- are the PortableCredential a relying party verifies, and never change.

BEGIN;

CREATE TABLE issuance_jobs (
    issuance_job_id   uuid PRIMARY KEY,
    tenant_id         uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id    uuid        NOT NULL REFERENCES institutions (institution_id),
    block_id          uuid        NOT NULL REFERENCES identity_blocks (block_id),
    block_version     integer     NOT NULL CHECK (block_version > 0),
    session_id        uuid        NOT NULL REFERENCES verification_sessions (session_id),
    decision_id       uuid        NOT NULL,
    policy_version    text        NOT NULL CHECK (policy_version <> ''),
    state             text        NOT NULL,
    version           integer     NOT NULL DEFAULT 1 CHECK (version > 0),

    -- Chosen at assembly.
    credential_id     uuid UNIQUE,
    lineage_id        uuid,
    supersedes        uuid,
    key_id            text,
    signing_object    bytea,
    credential_digest bytea UNIQUE CHECK (credential_digest IS NULL OR length(credential_digest) = 32),
    status_list_id    text,
    status_index      integer CHECK (status_index IS NULL OR status_index >= 0),
    valid_until       timestamptz,

    -- From the agent and the trust signer.
    signature         bytea CHECK (signature IS NULL OR length(signature) = 64),
    agent_counter     bigint,
    receipt           jsonb,
    receipt_log_seq   bigint CHECK (receipt_log_seq IS NULL OR receipt_log_seq > 0),

    -- The worker's bookkeeping.
    attempts          integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at   timestamptz NOT NULL DEFAULT now(),
    leased_until      timestamptz,
    leased_by         text,
    failure_reason    text,
    -- A signature made for a job that then failed: reconciliation expects it
    -- in the agent's log with no credential behind it.
    orphan_signature_digest bytea CHECK (orphan_signature_digest IS NULL OR length(orphan_signature_digest) = 32),
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),

    -- One job per block version and policy (§30.12: NAT(block_id, block_version, policy_version)).
    CONSTRAINT issuance_jobs_one_per_block_version UNIQUE (block_id, block_version, policy_version),
    CONSTRAINT issuance_jobs_assembled_complete CHECK (
        state IN ('REQUESTED', 'CANCELLED', 'FAILED')
        OR (credential_id IS NOT NULL AND lineage_id IS NOT NULL AND key_id IS NOT NULL AND signing_object IS NOT NULL
            AND credential_digest IS NOT NULL AND status_list_id IS NOT NULL AND status_index IS NOT NULL AND valid_until IS NOT NULL)),
    CONSTRAINT issuance_jobs_signed_has_signature CHECK (state NOT IN ('RECEIPT_PENDING', 'COMPLETED') OR signature IS NOT NULL),
    CONSTRAINT issuance_jobs_completed_has_receipt CHECK (state <> 'COMPLETED' OR (receipt IS NOT NULL AND receipt_log_seq IS NOT NULL)),
    CONSTRAINT issuance_jobs_failed_has_reason CHECK ((state = 'FAILED') = (failure_reason IS NOT NULL))
);

ALTER TABLE issuance_jobs ADD CONSTRAINT issuance_jobs_state_known CHECK (state IN (
    'CANCELLED', 'COMPLETED', 'FAILED', 'PAYLOAD_ASSEMBLED', 'RECEIPT_PENDING', 'REQUESTED', 'SIGNATURE_PENDING'));

CREATE INDEX issuance_jobs_due ON issuance_jobs (next_attempt_at)
    WHERE state IN ('REQUESTED', 'PAYLOAD_ASSEMBLED', 'SIGNATURE_PENDING', 'RECEIPT_PENDING');

CREATE TRIGGER trg_issuance_jobs_updated_at
    BEFORE UPDATE ON issuance_jobs
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

CREATE TABLE credentials (
    credential_id     uuid PRIMARY KEY,
    tenant_id         uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id    uuid        NOT NULL REFERENCES institutions (institution_id),
    issuance_job_id   uuid        NOT NULL UNIQUE REFERENCES issuance_jobs (issuance_job_id),
    lineage_id        uuid        NOT NULL,
    supersedes        uuid        REFERENCES credentials (credential_id),
    -- The IssuerCredentialRecord: why Bank A issued. Never in the portable bytes.
    block_id          uuid        NOT NULL REFERENCES identity_blocks (block_id),
    block_version     integer     NOT NULL CHECK (block_version > 0),
    session_id        uuid        NOT NULL REFERENCES verification_sessions (session_id),
    decision_id       uuid        NOT NULL,
    policy_version    text        NOT NULL,
    -- The PortableCredential: immutable (K2).
    signed_bytes      bytea       NOT NULL,
    signature         bytea       NOT NULL CHECK (length(signature) = 64),
    receipt           jsonb       NOT NULL,
    credential_digest bytea       NOT NULL UNIQUE CHECK (length(credential_digest) = 32),
    key_id            text        NOT NULL,
    receipt_log_seq   bigint      NOT NULL CHECK (receipt_log_seq > 0),
    status_list_id    text        NOT NULL,
    status_index      integer     NOT NULL CHECK (status_index >= 0),
    valid_until       timestamptz NOT NULL,
    -- The status projection, from credential_status_events.
    state             text        NOT NULL,
    version           integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    issued_at         timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT credentials_status_index_unique UNIQUE (status_list_id, status_index)
);

ALTER TABLE credentials ADD CONSTRAINT credentials_state_known CHECK (state IN (
    'ACTIVE', 'EXPIRED', 'REVOKED', 'SUPERSEDED', 'SUSPENDED'));

CREATE INDEX credentials_by_block ON credentials (block_id);
CREATE INDEX credentials_expiring ON credentials (valid_until) WHERE state IN ('ACTIVE', 'SUSPENDED');

-- K1 (invariant I1): a credential exists only as the completion of an issuance
-- job that holds exactly these signed bytes, their signature and a receipt.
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
       OR NEW.receipt IS NULL
    THEN
        RAISE EXCEPTION 'credential % does not match its issuance job', NEW.credential_id
            USING ERRCODE = 'check_violation', CONSTRAINT = 'credentials_from_a_receipted_job';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_credentials_from_a_receipted_job
    BEFORE INSERT ON credentials
    FOR EACH ROW EXECUTE FUNCTION ukyc_credentials_from_a_receipted_job();

-- K2: the portable credential and the record of why it was issued never
-- change. Only the status projection moves.
CREATE OR REPLACE FUNCTION ukyc_credentials_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF ROW(OLD.credential_id, OLD.tenant_id, OLD.institution_id, OLD.issuance_job_id, OLD.lineage_id, OLD.supersedes,
           OLD.block_id, OLD.block_version, OLD.session_id, OLD.decision_id, OLD.policy_version,
           OLD.signed_bytes, OLD.signature, OLD.receipt, OLD.credential_digest, OLD.key_id, OLD.receipt_log_seq,
           OLD.status_list_id, OLD.status_index, OLD.valid_until, OLD.issued_at)
       IS DISTINCT FROM
       ROW(NEW.credential_id, NEW.tenant_id, NEW.institution_id, NEW.issuance_job_id, NEW.lineage_id, NEW.supersedes,
           NEW.block_id, NEW.block_version, NEW.session_id, NEW.decision_id, NEW.policy_version,
           NEW.signed_bytes, NEW.signature, NEW.receipt, NEW.credential_digest, NEW.key_id, NEW.receipt_log_seq,
           NEW.status_list_id, NEW.status_index, NEW.valid_until, NEW.issued_at)
    THEN
        RAISE EXCEPTION 'credential % is immutable: only its status may change', OLD.credential_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_credentials_immutable
    BEFORE UPDATE ON credentials
    FOR EACH ROW EXECUTE FUNCTION ukyc_credentials_immutable();

-- The source of truth for status (08 §25.2): the credentials.state column is
-- its projection.
CREATE TABLE credential_status_events (
    credential_id uuid        NOT NULL REFERENCES credentials (credential_id),
    seq           integer     NOT NULL CHECK (seq > 0),
    tenant_id     uuid        NOT NULL REFERENCES tenants (tenant_id),
    status        text        NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REINSTATED', 'REVOKED', 'SUPERSEDED', 'EXPIRED')),
    reason_code   text        NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
    actor_kind    text        NOT NULL,
    actor_id      text        NOT NULL,
    at            timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (credential_id, seq)
);
SELECT ukyc_make_append_only('credential_status_events');

-- Claim values and salts for the claims a credential commits to, encrypted
-- under the issuer's pii key (C5). Written at assembly, before the credential
-- exists, so keyed by the job.
CREATE TABLE credential_disclosures (
    issuance_job_id uuid PRIMARY KEY REFERENCES issuance_jobs (issuance_job_id),
    credential_id   uuid        NOT NULL UNIQUE,
    tenant_id       uuid        NOT NULL REFERENCES tenants (tenant_id),
    disclosures_ct  bytea       NOT NULL,
    dek_id          text        NOT NULL REFERENCES wrapped_deks (dek_id),
    created_at      timestamptz NOT NULL DEFAULT now()
);

-- Salted commitments to the documents and evidence behind a credential, for
-- the issuer's audit and disputes; their salts are in the disclosures.
CREATE TABLE credential_documents (
    issuance_job_id uuid  NOT NULL REFERENCES issuance_jobs (issuance_job_id),
    ovd_id          uuid  NOT NULL REFERENCES ovd_records (ovd_id),
    commitment      bytea NOT NULL CHECK (length(commitment) = 32),
    PRIMARY KEY (issuance_job_id, ovd_id)
);
SELECT ukyc_make_append_only('credential_documents');

CREATE TABLE credential_evidence (
    issuance_job_id uuid  NOT NULL REFERENCES issuance_jobs (issuance_job_id),
    evidence_id     uuid  NOT NULL,
    commitment      bytea NOT NULL CHECK (length(commitment) = 32),
    PRIMARY KEY (issuance_job_id, evidence_id)
);
SELECT ukyc_make_append_only('credential_evidence');

-- Status lists (08 §25.2): one issuer's bitstring, 2 bits per entry.
CREATE TABLE status_lists (
    list_id        text PRIMARY KEY CHECK (list_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
    tenant_id      uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id uuid        NOT NULL REFERENCES institutions (institution_id),
    size           integer     NOT NULL CHECK (size >= 131072),
    allocated      integer     NOT NULL DEFAULT 0 CHECK (allocated >= 0),
    -- A status changed since the last publication.
    dirty          boolean     NOT NULL DEFAULT true,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT status_lists_not_overfull CHECK (allocated <= size)
);

CREATE TRIGGER trg_status_lists_updated_at
    BEFORE UPDATE ON status_lists
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

-- An index held by an issuance job, and then by its credential. A job that
-- fails or is cancelled releases its index; nothing was ever published for it.
CREATE TABLE status_list_allocations (
    list_id         text    NOT NULL REFERENCES status_lists (list_id),
    status_index    integer NOT NULL CHECK (status_index >= 0),
    issuance_job_id uuid    NOT NULL UNIQUE REFERENCES issuance_jobs (issuance_job_id),
    PRIMARY KEY (list_id, status_index)
);

-- Each published version: the signed list, and the registry entry anchoring it.
CREATE TABLE status_list_versions (
    list_id             text        NOT NULL REFERENCES status_lists (list_id),
    list_version        integer     NOT NULL CHECK (list_version > 0),
    institution_id      uuid        NOT NULL REFERENCES institutions (institution_id),
    signed_bytes        bytea       NOT NULL,
    signature           bytea       NOT NULL CHECK (length(signature) = 64),
    key_id              text        NOT NULL,
    list_digest         bytea       NOT NULL CHECK (length(list_digest) = 32),
    registry_log_seq    bigint      NOT NULL CHECK (registry_log_seq > 0),
    published_at        timestamptz NOT NULL,
    next_publication_by timestamptz NOT NULL,
    PRIMARY KEY (list_id, list_version),
    CONSTRAINT status_list_versions_heartbeat CHECK (next_publication_by > published_at)
);
SELECT ukyc_make_append_only('status_list_versions');

GRANT SELECT, INSERT, UPDATE ON issuance_jobs, credentials, status_lists TO ukyc_app;
GRANT SELECT, INSERT ON credential_disclosures TO ukyc_app;
GRANT SELECT, INSERT, DELETE ON status_list_allocations TO ukyc_app;
REVOKE DELETE ON issuance_jobs, credentials, status_lists FROM ukyc_app;
-- A relying party's verifier reads published lists, and nothing of the issuer's.
GRANT SELECT ON status_list_versions TO ukyc_verifier, ukyc_audit_reader;

COMMIT;
