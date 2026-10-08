-- The credential transfer: sessions, single-use codes and challenges,
-- authorizations, deliveries, and the transfer consent (Phase 1B, Sprint 1.6
-- batch 1).
--
-- Design references:
--   docs/phase-1/04-credential-and-presentation.md §15.12 (transfer record)
--   docs/phase-1/08-consent-authorization-revocation.md §23.3 (consent
--     artefact), §24.5 (authorization record)
--   docs/phase-1/10-state-machines.md §30.14–30.17, §30.21
--   docs/phase-1/11-events-audit-data-model-cache.md §33.3 (Transfer, Authorization)

BEGIN;

-- ---------------------------------------------------------------- transfers

-- A relier's request, and everything the transfer establishes on the way to
-- delivery. It belongs to the relier's tenant. The credential and its issuer
-- are set when the holder selects them, and are never shown to the relier.
CREATE TABLE credential_transfer_sessions (
    transfer_session_id      uuid PRIMARY KEY,
    tenant_id                uuid        NOT NULL REFERENCES tenants (tenant_id),
    relying_institution_id   uuid        NOT NULL REFERENCES institutions (institution_id),
    purpose_code             text        NOT NULL CHECK (purpose_code IN (
                                 'ACCOUNT_OPENING', 'LOAN_ORIGINATION', 'INSURANCE_ONBOARDING', 'LINK_EXISTING_RELATIONSHIP')),
    requested_claims         text[]      NOT NULL,
    min_assurance            text        NOT NULL CHECK (min_assurance IN ('AL1', 'AL2', 'AL3')),
    -- SHA-256 of the relier's 128-bit nonce: it binds consent and the
    -- presentation receipt to this request, and is never reused by the relier.
    rp_nonce_digest          bytea       NOT NULL CHECK (length(rp_nonce_digest) = 32),
    link_only                boolean     NOT NULL DEFAULT false,

    -- Set at selection.
    issuer_institution_id    uuid        REFERENCES institutions (institution_id),
    credential_id            uuid        REFERENCES credentials (credential_id),
    credential_lineage_id    uuid,

    state                    text        NOT NULL,
    version                  integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    requested_at             timestamptz NOT NULL DEFAULT now(),
    expires_at               timestamptz NOT NULL,
    authorized_at            timestamptz,
    delivered_at             timestamptz,
    terminal_reason_code     text,

    -- What each assertion rests on (§15.4), filled in as the transfer moves.
    authenticity_evidence_id   uuid,
    validity_evidence_id       uuid,
    consent_id                 uuid,
    capture_id                 uuid,
    liveness_evidence_id       uuid,
    holder_match_evidence_id   uuid,
    pre_disclosure_decision_id uuid,
    authorization_id           uuid,
    delivery_id                uuid,
    presentation_receipt       jsonb,

    holder_verification_attempts integer NOT NULL DEFAULT 0 CHECK (holder_verification_attempts BETWEEN 0 AND 3),

    -- The transfer worker's bookkeeping, for validation retried over time.
    validation_attempts      integer     NOT NULL DEFAULT 0 CHECK (validation_attempts >= 0),
    next_attempt_at          timestamptz NOT NULL DEFAULT now(),
    leased_until             timestamptz,
    leased_by                text,

    rp_policy_version        text,
    verifier_version         text,
    thresholds_version       text,
    updated_at               timestamptz NOT NULL DEFAULT now(),

    -- A relier never uses a nonce twice (§30.14: NAT(rp_institution_id, rp_nonce_digest)).
    CONSTRAINT credential_transfer_sessions_nonce_once UNIQUE (relying_institution_id, rp_nonce_digest),
    CONSTRAINT credential_transfer_sessions_link_only_asks_nothing CHECK (NOT link_only OR cardinality(requested_claims) = 0),
    CONSTRAINT credential_transfer_sessions_selection_whole CHECK (
        (issuer_institution_id IS NULL) = (credential_id IS NULL) AND (credential_id IS NULL) = (credential_lineage_id IS NULL)
    ),
    -- Past selection a transfer always names its credential.
    CONSTRAINT credential_transfer_sessions_selected_names_credential CHECK (
        state IN ('REQUESTED', 'HOLDER_ENGAGED', 'CANCELLED', 'EXPIRED') OR credential_id IS NOT NULL
    ),
    CONSTRAINT credential_transfer_sessions_expiry_after_request CHECK (expires_at > requested_at)
);

ALTER TABLE credential_transfer_sessions ADD CONSTRAINT credential_transfer_sessions_state_known CHECK (state IN (
    'AUTHORIZATION_REVOKED', 'AUTHORIZED', 'CANCELLED', 'CONSENT_CAPTURED', 'CONSENT_DENIED', 'CONSENT_REVOKED',
    'CREDENTIAL_EXPIRED', 'CREDENTIAL_INVALID', 'CREDENTIAL_REVOKED', 'CREDENTIAL_SELECTED', 'CREDENTIAL_SIGNATURE_INVALID',
    'CREDENTIAL_VALIDATED', 'DELIVERED', 'DELIVERY_EXPIRED', 'DELIVERY_PENDING', 'EXPIRED', 'HOLDER_ENGAGED', 'HOLDER_MISMATCH',
    'HOLDER_VERIFICATION_PENDING', 'HOLDER_VERIFIED', 'INCONCLUSIVE', 'ISSUER_SIGNATURE_VERIFIED', 'LIVENESS_FAILED',
    'POLICY_REJECTED', 'PRE_DISCLOSURE_ACCEPTED', 'REQUESTED'));

CREATE INDEX credential_transfer_sessions_due ON credential_transfer_sessions (next_attempt_at)
    WHERE state IN ('CREDENTIAL_SELECTED', 'ISSUER_SIGNATURE_VERIFIED');
CREATE INDEX credential_transfer_sessions_expiring ON credential_transfer_sessions (expires_at)
    WHERE state IN ('REQUESTED', 'HOLDER_ENGAGED', 'CREDENTIAL_SELECTED', 'ISSUER_SIGNATURE_VERIFIED', 'CREDENTIAL_VALIDATED',
                    'CONSENT_CAPTURED', 'HOLDER_VERIFICATION_PENDING', 'HOLDER_VERIFIED', 'PRE_DISCLOSURE_ACCEPTED');
CREATE INDEX credential_transfer_sessions_by_credential ON credential_transfer_sessions (credential_id) WHERE credential_id IS NOT NULL;

CREATE TRIGGER trg_credential_transfer_sessions_updated_at
    BEFORE UPDATE ON credential_transfer_sessions
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

-- What a relier asked for, and whom for, never changes.
CREATE OR REPLACE FUNCTION ukyc_credential_transfer_sessions_request_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF ROW(OLD.transfer_session_id, OLD.tenant_id, OLD.relying_institution_id, OLD.purpose_code, OLD.requested_claims,
           OLD.min_assurance, OLD.rp_nonce_digest, OLD.link_only, OLD.requested_at, OLD.expires_at)
       IS DISTINCT FROM
       ROW(NEW.transfer_session_id, NEW.tenant_id, NEW.relying_institution_id, NEW.purpose_code, NEW.requested_claims,
           NEW.min_assurance, NEW.rp_nonce_digest, NEW.link_only, NEW.requested_at, NEW.expires_at)
    THEN
        RAISE EXCEPTION 'transfer % is immutable in what was requested', OLD.transfer_session_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- A selected credential stays selected.
    IF OLD.credential_id IS NOT NULL AND ROW(OLD.credential_id, OLD.issuer_institution_id, OLD.credential_lineage_id)
       IS DISTINCT FROM ROW(NEW.credential_id, NEW.issuer_institution_id, NEW.credential_lineage_id)
    THEN
        RAISE EXCEPTION 'transfer % has already selected its credential', OLD.transfer_session_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_credential_transfer_sessions_request_immutable
    BEFORE UPDATE ON credential_transfer_sessions
    FOR EACH ROW EXECUTE FUNCTION ukyc_credential_transfer_sessions_request_immutable();

-- ---------------------------------------------------------------- single-use codes (§30.21)

-- A code is kept only as keyed digests: of its 128-bit form (the QR payload),
-- and of the secret part of its human form, which is found by its locator.
-- Wrong guesses at a human form count against the code its locator names.

-- The request code, shown by the relier's channel. It belongs to the relier's tenant.
CREATE TABLE request_codes (
    code_id             uuid PRIMARY KEY,
    tenant_id           uuid        NOT NULL REFERENCES tenants (tenant_id),
    transfer_session_id uuid        NOT NULL UNIQUE REFERENCES credential_transfer_sessions (transfer_session_id),
    code_hash           bytea       NOT NULL UNIQUE CHECK (length(code_hash) = 32),
    locator             text        NOT NULL CHECK (locator ~ '^[0-9A-Z]{4}$'),
    human_hash          bytea       NOT NULL CHECK (length(human_hash) = 32),
    attempts            integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    state               text        NOT NULL,
    version             integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    issued_at           timestamptz NOT NULL DEFAULT now(),
    expires_at          timestamptz NOT NULL,
    redeemed_at         timestamptz,
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT request_codes_redeemed_has_time CHECK ((state = 'REDEEMED') = (redeemed_at IS NOT NULL)),
    CONSTRAINT request_codes_expiry_after_issue CHECK (expires_at > issued_at)
);
ALTER TABLE request_codes ADD CONSTRAINT request_codes_state_known CHECK (state IN ('EXPIRED', 'ISSUED', 'REDEEMED', 'REVOKED'));
CREATE UNIQUE INDEX request_codes_live_locator ON request_codes (locator) WHERE state = 'ISSUED';
CREATE INDEX request_codes_expiring ON request_codes (expires_at) WHERE state = 'ISSUED';

-- The share code, issued by Bank A for its own credential after it has
-- authenticated its customer in its own channel. It belongs to the issuer's
-- tenant and names no transfer: the transfer names it, so the issuer's records
-- never learn which relier its customer went to.
CREATE TABLE share_codes (
    code_id             uuid PRIMARY KEY,
    tenant_id           uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id      uuid        NOT NULL REFERENCES institutions (institution_id),
    credential_id       uuid        NOT NULL REFERENCES credentials (credential_id),
    code_hash           bytea       NOT NULL UNIQUE CHECK (length(code_hash) = 32),
    locator             text        NOT NULL CHECK (locator ~ '^[0-9A-Z]{4}$'),
    human_hash          bytea       NOT NULL CHECK (length(human_hash) = 32),
    attempts            integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    state               text        NOT NULL,
    version             integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    issued_at           timestamptz NOT NULL DEFAULT now(),
    expires_at          timestamptz NOT NULL,
    redeemed_at         timestamptz,
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT share_codes_redeemed_has_time CHECK ((state = 'REDEEMED') = (redeemed_at IS NOT NULL)),
    CONSTRAINT share_codes_expiry_after_issue CHECK (expires_at > issued_at)
);
ALTER TABLE share_codes ADD CONSTRAINT share_codes_state_known CHECK (state IN ('EXPIRED', 'ISSUED', 'REDEEMED', 'REVOKED'));
CREATE UNIQUE INDEX share_codes_live_locator ON share_codes (locator) WHERE state = 'ISSUED';
CREATE INDEX share_codes_expiring ON share_codes (expires_at) WHERE state = 'ISSUED';
CREATE INDEX share_codes_by_credential ON share_codes (credential_id);

ALTER TABLE credential_transfer_sessions
    ADD COLUMN request_code_id uuid REFERENCES request_codes (code_id),
    ADD COLUMN share_code_id   uuid UNIQUE REFERENCES share_codes (code_id);

-- The capture challenge for a transfer's holder verification (§17.1). It
-- embeds the consent artefact's digest, so a capture answers one consent. A
-- capture's digest may answer only one challenge, ever. Initial-KYC
-- challenges (the onboarding context) are not built yet.
CREATE TABLE capture_challenges (
    challenge_id            uuid PRIMARY KEY,
    tenant_id               uuid        NOT NULL REFERENCES tenants (tenant_id),
    context                 text        NOT NULL CHECK (context = 'CREDENTIAL_PRESENTATION'),
    transfer_session_id     uuid        NOT NULL REFERENCES credential_transfer_sessions (transfer_session_id),
    server_nonce_hash       bytea       NOT NULL CHECK (length(server_nonce_hash) = 32),
    visual_code_hash        bytea       NOT NULL CHECK (length(visual_code_hash) = 32),
    active_sequence         text[]      NOT NULL CHECK (cardinality(active_sequence) > 0),
    consent_artefact_digest bytea       NOT NULL CHECK (length(consent_artefact_digest) = 32),
    min_capture_ms          integer     NOT NULL CHECK (min_capture_ms > 0),
    max_capture_ms          integer     NOT NULL,
    state                   text        NOT NULL,
    version                 integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    issued_at               timestamptz NOT NULL DEFAULT now(),
    respond_by              timestamptz NOT NULL,
    capture_digest          bytea       UNIQUE CHECK (capture_digest IS NULL OR length(capture_digest) = 32),
    redeemed_at             timestamptz,
    updated_at              timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT capture_challenges_bounds CHECK (max_capture_ms > min_capture_ms),
    CONSTRAINT capture_challenges_redeemed_by_a_capture CHECK (
        (state = 'REDEEMED') = (redeemed_at IS NOT NULL AND capture_digest IS NOT NULL)
    ),
    CONSTRAINT capture_challenges_respond_after_issue CHECK (respond_by > issued_at)
);
ALTER TABLE capture_challenges ADD CONSTRAINT capture_challenges_state_known CHECK (state IN ('EXPIRED', 'ISSUED', 'REDEEMED', 'REVOKED'));
-- One live challenge per transfer.
CREATE UNIQUE INDEX capture_challenges_one_live ON capture_challenges (transfer_session_id) WHERE state = 'ISSUED';

-- A token's secret and binding never change; only its lifecycle does.
CREATE OR REPLACE FUNCTION ukyc_tokens_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.code_hash IS DISTINCT FROM NEW.code_hash OR OLD.human_hash IS DISTINCT FROM NEW.human_hash
       OR OLD.locator IS DISTINCT FROM NEW.locator OR OLD.tenant_id IS DISTINCT FROM NEW.tenant_id
       OR OLD.issued_at IS DISTINCT FROM NEW.issued_at OR OLD.expires_at IS DISTINCT FROM NEW.expires_at
    THEN
        RAISE EXCEPTION 'code % is immutable: only its lifecycle may change', OLD.code_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_request_codes_immutable BEFORE UPDATE ON request_codes
    FOR EACH ROW EXECUTE FUNCTION ukyc_tokens_immutable();
CREATE TRIGGER trg_share_codes_immutable BEFORE UPDATE ON share_codes
    FOR EACH ROW EXECUTE FUNCTION ukyc_tokens_immutable();

CREATE OR REPLACE FUNCTION ukyc_capture_challenges_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF ROW(OLD.challenge_id, OLD.tenant_id, OLD.context, OLD.transfer_session_id, OLD.server_nonce_hash, OLD.visual_code_hash,
           OLD.active_sequence, OLD.consent_artefact_digest, OLD.min_capture_ms, OLD.max_capture_ms, OLD.issued_at, OLD.respond_by)
       IS DISTINCT FROM
       ROW(NEW.challenge_id, NEW.tenant_id, NEW.context, NEW.transfer_session_id, NEW.server_nonce_hash, NEW.visual_code_hash,
           NEW.active_sequence, NEW.consent_artefact_digest, NEW.min_capture_ms, NEW.max_capture_ms, NEW.issued_at, NEW.respond_by)
       OR (OLD.capture_digest IS NOT NULL AND OLD.capture_digest IS DISTINCT FROM NEW.capture_digest)
    THEN
        RAISE EXCEPTION 'challenge % is immutable: only its lifecycle may change', OLD.challenge_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_capture_challenges_immutable BEFORE UPDATE ON capture_challenges
    FOR EACH ROW EXECUTE FUNCTION ukyc_capture_challenges_immutable();

-- ---------------------------------------------------------------- the transfer consent (§23.3)

ALTER TABLE consents DROP CONSTRAINT consents_consent_type_check;
ALTER TABLE consents ADD CONSTRAINT consents_consent_type_check CHECK (consent_type IN (
    'BIOMETRIC_REUSE_ENROLLMENT', 'SOURCE_DOCUMENT_FETCH', 'BIOMETRIC_AUTH', 'TRANSFER_DISCLOSURE'));

ALTER TABLE consents
    ALTER COLUMN session_id DROP NOT NULL,
    ALTER COLUMN granted_by DROP NOT NULL,
    ALTER COLUMN granted_at DROP NOT NULL,
    ADD COLUMN transfer_session_id uuid UNIQUE REFERENCES credential_transfer_sessions (transfer_session_id),
    -- The artefact exactly as rendered and bound (JCS), and its SHA-256, which
    -- the capture challenge embeds.
    ADD COLUMN artefact        jsonb,
    ADD COLUMN artefact_digest bytea CHECK (artefact_digest IS NULL OR length(artefact_digest) = 32),
    ADD COLUMN captured_at     timestamptz,
    ADD COLUMN denied_at       timestamptz,
    ADD COLUMN withdrawn_at    timestamptz;

-- Onboarding types stay what they were: granted by the institution at creation
-- (granted_at keeps its default), in a verification session. A transfer consent
-- is inserted with no grant, and granted once, later.
ALTER TABLE consents
    ADD CONSTRAINT consents_bound_to_one_session CHECK (
        CASE WHEN consent_type = 'TRANSFER_DISCLOSURE'
             THEN transfer_session_id IS NOT NULL AND session_id IS NULL AND artefact IS NOT NULL AND artefact_digest IS NOT NULL
             ELSE session_id IS NOT NULL AND transfer_session_id IS NULL AND artefact IS NULL
                  AND granted_by IS NOT NULL AND granted_at IS NOT NULL
        END
    ),
    -- A transfer consent is granted only after capture, and is usable only once granted.
    ADD CONSTRAINT consents_granted_has_grant CHECK (
        state NOT IN ('GRANTED', 'CONSUMED', 'WITHDRAWN') OR (granted_at IS NOT NULL AND granted_by IS NOT NULL)
    ),
    ADD CONSTRAINT consents_captured_has_time CHECK (
        consent_type <> 'TRANSFER_DISCLOSURE' OR state IN ('REQUESTED', 'DENIED', 'EXPIRED') OR captured_at IS NOT NULL
    ),
    ADD CONSTRAINT consents_denied_has_time CHECK ((state = 'DENIED') = (denied_at IS NOT NULL)),
    ADD CONSTRAINT consents_withdrawn_has_time CHECK ((state = 'WITHDRAWN') = (withdrawn_at IS NOT NULL)),
    -- Only a transfer consent is drafted, captured, denied or withdrawn.
    ADD CONSTRAINT consents_transfer_states CHECK (
        consent_type = 'TRANSFER_DISCLOSURE' OR state NOT IN ('REQUESTED', 'CAPTURED', 'DENIED', 'WITHDRAWN')
    );

ALTER TABLE consents DROP CONSTRAINT consents_consumed_names_consumer;
ALTER TABLE consents ADD CONSTRAINT consents_consumed_names_consumer CHECK (
    (state IN ('CONSUMED', 'WITHDRAWN')) = (consumed_by IS NOT NULL AND consumed_at IS NOT NULL)
);

ALTER TABLE consents DROP CONSTRAINT consents_state_known;
ALTER TABLE consents ADD CONSTRAINT consents_state_known CHECK (state IN (
    'CAPTURED', 'CONSUMED', 'DENIED', 'EXPIRED', 'GRANTED', 'REQUESTED', 'REVOKED', 'WITHDRAWN'));

CREATE INDEX consents_transfer_expiry ON consents (valid_until) WHERE state IN ('REQUESTED', 'CAPTURED');

-- The scope and validity of a consent never change, and neither does a
-- transfer consent's artefact. A transfer consent's grant is written once, when
-- it is granted.
CREATE OR REPLACE FUNCTION ukyc_consents_core_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF ROW(OLD.consent_id, OLD.tenant_id, OLD.institution_id, OLD.session_id, OLD.consent_type,
           OLD.consent_text_version, OLD.valid_until, OLD.transfer_session_id, OLD.artefact, OLD.artefact_digest)
       IS DISTINCT FROM
       ROW(NEW.consent_id, NEW.tenant_id, NEW.institution_id, NEW.session_id, NEW.consent_type,
           NEW.consent_text_version, NEW.valid_until, NEW.transfer_session_id, NEW.artefact, NEW.artefact_digest)
    THEN
        -- A changed scope or validity is a new consent, never an edited one.
        RAISE EXCEPTION 'consent % is immutable: only its lifecycle may change', OLD.consent_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF ROW(OLD.granted_by, OLD.granted_at) IS DISTINCT FROM ROW(NEW.granted_by, NEW.granted_at)
       AND NOT (OLD.granted_at IS NULL AND OLD.state = 'CAPTURED' AND NEW.state = 'GRANTED')
    THEN
        RAISE EXCEPTION 'consent % was granted once, and its grant is not rewritten', OLD.consent_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

-- ---------------------------------------------------------------- authorizations (§24.5)

CREATE TABLE authorizations (
    authorization_id        uuid PRIMARY KEY,
    tenant_id               uuid        NOT NULL REFERENCES tenants (tenant_id),
    transfer_session_id     uuid        NOT NULL UNIQUE REFERENCES credential_transfer_sessions (transfer_session_id),
    consent_id              uuid        NOT NULL UNIQUE REFERENCES consents (consent_id),
    audience_institution_id uuid        NOT NULL REFERENCES institutions (institution_id),
    purpose_code            text        NOT NULL,
    action                  text        NOT NULL CHECK (action IN ('MATERIALIZE_CLAIMS', 'LINK_ONLY')),
    disclosed_claims        text[]      NOT NULL,
    credential_digest       bytea       NOT NULL CHECK (length(credential_digest) = 32),
    issued_at               timestamptz NOT NULL DEFAULT now(),
    expires_at              timestamptz NOT NULL,
    max_materializations    integer     NOT NULL DEFAULT 1 CHECK (max_materializations = 1),
    state                   text        NOT NULL,
    version                 integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    invalidation_reason     text        CHECK (invalidation_reason IN (
                                'CREDENTIAL_REVOKED', 'CONSENT_WITHDRAWN', 'KEY_COMPROMISED', 'INSTITUTION_SUSPENDED')),
    updated_at              timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT authorizations_invalidated_has_reason CHECK ((state = 'INVALIDATED') = (invalidation_reason IS NOT NULL)),
    CONSTRAINT authorizations_link_only_discloses_nothing CHECK (action <> 'LINK_ONLY' OR cardinality(disclosed_claims) = 0),
    CONSTRAINT authorizations_expiry_after_issue CHECK (expires_at > issued_at)
);
ALTER TABLE authorizations ADD CONSTRAINT authorizations_state_known CHECK (state IN ('EXERCISED', 'EXPIRED', 'INVALIDATED', 'ISSUED'));
CREATE INDEX authorizations_expiring ON authorizations (expires_at) WHERE state = 'ISSUED';

CREATE OR REPLACE FUNCTION ukyc_authorizations_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF ROW(OLD.authorization_id, OLD.tenant_id, OLD.transfer_session_id, OLD.consent_id, OLD.audience_institution_id,
           OLD.purpose_code, OLD.action, OLD.disclosed_claims, OLD.credential_digest, OLD.issued_at, OLD.expires_at,
           OLD.max_materializations)
       IS DISTINCT FROM
       ROW(NEW.authorization_id, NEW.tenant_id, NEW.transfer_session_id, NEW.consent_id, NEW.audience_institution_id,
           NEW.purpose_code, NEW.action, NEW.disclosed_claims, NEW.credential_digest, NEW.issued_at, NEW.expires_at,
           NEW.max_materializations)
    THEN
        RAISE EXCEPTION 'authorization % is immutable: only its lifecycle may change', OLD.authorization_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_authorizations_immutable BEFORE UPDATE ON authorizations
    FOR EACH ROW EXECUTE FUNCTION ukyc_authorizations_immutable();

-- ---------------------------------------------------------------- deliveries (§30.17)

CREATE TABLE deliveries (
    delivery_id         uuid PRIMARY KEY,
    tenant_id           uuid        NOT NULL REFERENCES tenants (tenant_id),
    authorization_id    uuid        NOT NULL UNIQUE REFERENCES authorizations (authorization_id),
    transfer_session_id uuid        NOT NULL UNIQUE REFERENCES credential_transfer_sessions (transfer_session_id),
    state               text        NOT NULL,
    version             integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at          timestamptz NOT NULL DEFAULT now(),
    materialized_at     timestamptz,
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT deliveries_materialized_has_time CHECK ((state = 'MATERIALIZED') = (materialized_at IS NOT NULL))
);
ALTER TABLE deliveries ADD CONSTRAINT deliveries_state_known CHECK (state IN ('AVAILABLE', 'EXPIRED', 'MATERIALIZED', 'REVOKED'));

CREATE TRIGGER trg_deliveries_updated_at BEFORE UPDATE ON deliveries
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

-- ---------------------------------------------------------------- privileges

GRANT SELECT, INSERT, UPDATE ON credential_transfer_sessions, request_codes, share_codes, capture_challenges,
    authorizations, deliveries TO ukyc_app;
REVOKE DELETE ON credential_transfer_sessions, request_codes, share_codes, capture_challenges,
    authorizations, deliveries FROM ukyc_app;

COMMIT;
