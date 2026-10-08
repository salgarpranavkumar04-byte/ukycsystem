-- The reliance graph: a relier's own record of what it relied on.
--
-- Design references:
--   docs/phase-1/02-identity-blocks-and-reliance-graph.md §8-9
--   docs/phase-1/10-state-machines.md §30.11
--   docs/phase-1/11-events-audit-data-model-cache.md §33

BEGIN;

-- A link belongs to the relier: its tenant, its block, and the issuer's
-- institution, which it already knows from the credential. What it does NOT
-- hold is the issuer's block or subject: the only reference across is the
-- opaque lineage ref, which the platform's router alone resolves (§9.2).
CREATE TABLE reliance_links (
    link_id                uuid PRIMARY KEY,
    tenant_id              uuid        NOT NULL REFERENCES tenants (tenant_id),
    relier_institution_id  uuid        NOT NULL REFERENCES institutions (institution_id),
    relier_block_id        uuid        NOT NULL REFERENCES identity_blocks (block_id),
    issuer_institution_id  uuid        NOT NULL REFERENCES institutions (institution_id),
    -- HMAC(platform routing key, issuer institution || credential lineage).
    -- Opaque to the relier, and not a credential id: it says nothing about
    -- which credential of the lineage was presented.
    issuer_lineage_ref     bytea       NOT NULL CHECK (length(issuer_lineage_ref) = 32),
    link_type              text        NOT NULL CHECK (link_type IN ('CREDENTIAL_RELIANCE', 'EXISTING_CUSTOMER_LINK')),
    purpose_code           text        NOT NULL,
    -- What the relier may rely on, and until when. Extended by a later
    -- presentation of the same lineage, never shortened.
    valid_from             timestamptz NOT NULL DEFAULT now(),
    reliance_valid_until   timestamptz NOT NULL,
    upstream_assurance     text        NOT NULL,
    holder_verification_assurance text NOT NULL,
    retention_until        timestamptz,
    state                  text        NOT NULL,
    version                integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now(),
    -- One link per relier block and issuer lineage: a second presentation
    -- appends a basis rather than making a second edge (§8.5).
    CONSTRAINT reliance_links_one_per_pair UNIQUE (relier_block_id, issuer_lineage_ref),
    CONSTRAINT reliance_links_validity CHECK (reliance_valid_until > valid_from),
    CONSTRAINT reliance_links_retention_when_kept CHECK (
        state NOT IN ('RETENTION_ONLY', 'REVOKED', 'CLOSED') OR retention_until IS NOT NULL
    )
);
ALTER TABLE reliance_links ADD CONSTRAINT reliance_links_state_known CHECK (
    state IN ('ACTIVE', 'SUSPENDED', 'EXPIRED', 'RETENTION_ONLY', 'REVOKED', 'CLOSED'));
CREATE INDEX reliance_links_block ON reliance_links (relier_block_id, state);
CREATE INDEX reliance_links_expiry ON reliance_links (reliance_valid_until) WHERE state = 'ACTIVE';
CREATE INDEX reliance_links_retention ON reliance_links (retention_until)
    WHERE state IN ('RETENTION_ONLY', 'REVOKED');

-- Why a link exists, once per presentation it rests on. Append-only: a link's
-- provenance is never rewritten, only added to.
CREATE TABLE reliance_link_basis (
    link_id                    uuid        NOT NULL REFERENCES reliance_links (link_id),
    transfer_session_id        uuid PRIMARY KEY REFERENCES credential_transfer_sessions (transfer_session_id),
    reuse_session_id           uuid        NOT NULL REFERENCES verification_sessions (session_id),
    decision_id                uuid        NOT NULL REFERENCES decisions (decision_id),
    consent_id                 uuid        NOT NULL REFERENCES consents (consent_id),
    authorization_id           uuid        NOT NULL REFERENCES authorizations (authorization_id),
    authenticity_evidence_id   uuid        NOT NULL REFERENCES evidence (evidence_id),
    validity_evidence_id       uuid        NOT NULL REFERENCES evidence (evidence_id),
    liveness_evidence_id       uuid        NOT NULL REFERENCES evidence (evidence_id),
    holder_match_evidence_id   uuid        NOT NULL REFERENCES evidence (evidence_id),
    reuse_evidence_id          uuid        NOT NULL REFERENCES evidence (evidence_id),
    credential_digest          bytea       NOT NULL CHECK (length(credential_digest) = 32),
    presentation_receipt_digest bytea      NOT NULL CHECK (length(presentation_receipt_digest) = 32),
    disclosed_claims           text[]      NOT NULL,
    relier_policy_version      text        NOT NULL,
    created_at                 timestamptz NOT NULL DEFAULT now()
);
SELECT ukyc_make_append_only('reliance_link_basis');
CREATE INDEX reliance_link_basis_link ON reliance_link_basis (link_id, created_at);

-- A basis is refused unless the transfer was DELIVERED to the same institution
-- that owns the link, and the reuse session that decided is VERIFIED and that
-- institution's own (invariant I11). There is no API that creates a link; this
-- is what makes that true of the database as well.
CREATE OR REPLACE FUNCTION ukyc_reliance_basis_is_earned()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    relier uuid;
    transfer_state text;
    audience uuid;
    session_state text;
    session_type text;
    session_institution uuid;
BEGIN
    SELECT l.relier_institution_id INTO relier FROM reliance_links l WHERE l.link_id = NEW.link_id;
    SELECT t.state, a.audience_institution_id INTO transfer_state, audience
      FROM credential_transfer_sessions t
      JOIN authorizations a ON a.transfer_session_id = t.transfer_session_id
     WHERE t.transfer_session_id = NEW.transfer_session_id;
    SELECT s.state, s.session_type, s.institution_id INTO session_state, session_type, session_institution
      FROM verification_sessions s WHERE s.session_id = NEW.reuse_session_id;

    IF transfer_state IS DISTINCT FROM 'DELIVERED' THEN
        RAISE EXCEPTION 'a reliance basis needs a DELIVERED transfer, not %', coalesce(transfer_state, 'none')
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF audience IS DISTINCT FROM relier THEN
        RAISE EXCEPTION 'a reliance basis names a transfer delivered to another institution'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF session_state IS DISTINCT FROM 'VERIFIED' OR session_type IS DISTINCT FROM 'ONBOARDING_REUSE' THEN
        RAISE EXCEPTION 'a reliance basis needs a VERIFIED reuse session, not % %',
            coalesce(session_type, 'none'), coalesce(session_state, 'none')
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF session_institution IS DISTINCT FROM relier THEN
        RAISE EXCEPTION 'a reliance basis names another institution''s session'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_reliance_basis_is_earned BEFORE INSERT ON reliance_link_basis
    FOR EACH ROW EXECUTE FUNCTION ukyc_reliance_basis_is_earned();

-- What happened to a link, in order: suspensions, reinstatements, revocations,
-- and the reasons each carried.
CREATE TABLE reliance_link_events (
    link_id     uuid        NOT NULL REFERENCES reliance_links (link_id),
    seq         bigint      NOT NULL,
    from_state  text        NOT NULL,
    to_state    text        NOT NULL,
    reason_code text        NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]*$'),
    actor_kind  text        NOT NULL,
    actor_id    text        NOT NULL,
    at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (link_id, seq)
);
SELECT ukyc_make_append_only('reliance_link_events');

-- The router's own mapping, in the PLATFORM's tenant: which links a lineage
-- reaches. The issuer never reads it, and it is never exposed by any API
-- (§8.4, query G4).
CREATE TABLE reliance_routes (
    issuer_lineage_ref bytea       NOT NULL CHECK (length(issuer_lineage_ref) = 32),
    link_id            uuid        NOT NULL REFERENCES reliance_links (link_id),
    tenant_id          uuid        NOT NULL REFERENCES tenants (tenant_id),
    active             boolean     NOT NULL DEFAULT true,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer_lineage_ref, link_id)
);
CREATE INDEX reliance_routes_active ON reliance_routes (issuer_lineage_ref) WHERE active;

-- Notices an institution pulls: coarse, in its own tenant, and never naming
-- another institution's records (§8.4). Reliers get upstream credential and key
-- notices; issuers get their own operational ones.
CREATE TABLE institution_notices (
    notice_id      uuid PRIMARY KEY,
    tenant_id      uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id uuid        NOT NULL REFERENCES institutions (institution_id),
    notice_type    text        NOT NULL CHECK (notice_type ~ '^[A-Z][A-Z0-9_]*$'),
    -- What the notice is about, in the recipient's own vocabulary: its link,
    -- its block, its credential. Never another institution's identifier.
    subject_type   text        NOT NULL CHECK (subject_type ~ '^[a-z][a-z0-9_]*$'),
    subject_id     uuid        NOT NULL,
    reason_class   text        CHECK (reason_class IS NULL OR reason_class ~ '^[A-Z][A-Z0-9_]*$'),
    created_at     timestamptz NOT NULL DEFAULT now(),
    acknowledged_at timestamptz,
    acknowledged_by text,
    CONSTRAINT institution_notices_acknowledged_by_someone CHECK (
        (acknowledged_at IS NULL) = (acknowledged_by IS NULL)
    ),
    -- One notice per event and subject: a router that runs twice writes once.
    CONSTRAINT institution_notices_once UNIQUE (tenant_id, notice_type, subject_id, created_at)
);
CREATE INDEX institution_notices_unread ON institution_notices (tenant_id, created_at)
    WHERE acknowledged_at IS NULL;

CREATE TRIGGER trg_reliance_links_updated_at BEFORE UPDATE ON reliance_links
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

-- The runtime role may read and write the links, the routes and the notices,
-- and only append to the basis and the history (the append-only helper has
-- already narrowed those two).
GRANT SELECT, INSERT, UPDATE ON reliance_links, reliance_routes, institution_notices TO ukyc_app;
REVOKE DELETE ON reliance_links, reliance_routes, institution_notices FROM ukyc_app;

COMMIT;
