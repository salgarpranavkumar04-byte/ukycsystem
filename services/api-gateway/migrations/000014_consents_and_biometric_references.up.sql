-- Onboarding consents and holder biometric references.
--
-- Design references:
--   docs/phase-1/08-consent-authorization-revocation.md §23.2
--   docs/phase-1/10-state-machines.md §30.10, §30.15 (onboarding types)
--   docs/phase-1/14-threat-and-privacy-model.md (biometric handling)

BEGIN;

-- ---------------------------------------------------------------- consents

CREATE TABLE consents (
    consent_id           uuid PRIMARY KEY,
    tenant_id            uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id       uuid        NOT NULL REFERENCES institutions (institution_id),
    session_id           uuid        NOT NULL REFERENCES verification_sessions (session_id),

    -- TRANSFER_DISCLOSURE arrives with Phase 1B.
    consent_type         text        NOT NULL CHECK (consent_type IN (
                             'BIOMETRIC_REUSE_ENROLLMENT', 'SOURCE_DOCUMENT_FETCH', 'BIOMETRIC_AUTH')),
    -- The institution's consent text, by version; the text itself is theirs.
    consent_text_version text        NOT NULL CHECK (consent_text_version <> ''),
    granted_by           text        NOT NULL CHECK (granted_by <> ''),
    granted_at           timestamptz NOT NULL DEFAULT now(),
    valid_until          timestamptz NOT NULL,

    state                text        NOT NULL,
    version              integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    consumed_by          uuid,
    consumed_at          timestamptz,
    revoked_at           timestamptz,
    revocation_reason    text        CHECK (revocation_reason IN ('HOLDER_REVOKED', 'SESSION_CANCELLED', 'SESSION_FAILED')),
    expired_at           timestamptz,
    updated_at           timestamptz NOT NULL DEFAULT now(),

    -- One consent of a type per session.
    CONSTRAINT consents_session_type_unique UNIQUE (session_id, consent_type),
    CONSTRAINT consents_session_key UNIQUE (consent_id, session_id),
    CONSTRAINT consents_validity_after_grant CHECK (valid_until > granted_at),
    CONSTRAINT consents_consumed_names_consumer CHECK (
        (state = 'CONSUMED') = (consumed_by IS NOT NULL AND consumed_at IS NOT NULL)
    ),
    -- Enrollment consent is never "used up": it stands for as long as the
    -- reference it permits, and revoking it destroys that reference.
    CONSTRAINT consents_enrollment_not_consumed CHECK (
        state <> 'CONSUMED' OR consent_type <> 'BIOMETRIC_REUSE_ENROLLMENT'
    ),
    CONSTRAINT consents_revoked_has_reason CHECK (
        (state = 'REVOKED') = (revoked_at IS NOT NULL AND revocation_reason IS NOT NULL)
    ),
    CONSTRAINT consents_expired_has_time CHECK ((state = 'EXPIRED') = (expired_at IS NOT NULL))
);

ALTER TABLE consents ADD CONSTRAINT consents_state_known CHECK (state IN ('CONSUMED', 'EXPIRED', 'GRANTED', 'REVOKED'));

CREATE INDEX consents_expiry ON consents (valid_until) WHERE state = 'GRANTED';

CREATE OR REPLACE FUNCTION ukyc_consents_core_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF ROW(OLD.consent_id, OLD.tenant_id, OLD.institution_id, OLD.session_id, OLD.consent_type,
           OLD.consent_text_version, OLD.granted_by, OLD.granted_at, OLD.valid_until)
       IS DISTINCT FROM
       ROW(NEW.consent_id, NEW.tenant_id, NEW.institution_id, NEW.session_id, NEW.consent_type,
           NEW.consent_text_version, NEW.granted_by, NEW.granted_at, NEW.valid_until)
    THEN
        -- A changed scope or validity is a new consent, never an edited one.
        RAISE EXCEPTION 'consent % is immutable: only its lifecycle may change', OLD.consent_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_consents_core_immutable
    BEFORE UPDATE ON consents
    FOR EACH ROW EXECUTE FUNCTION ukyc_consents_core_immutable();

-- ---------------------------------------------------------------- references

CREATE TABLE holder_biometric_references (
    reference_id            uuid PRIMARY KEY,
    tenant_id               uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id          uuid        NOT NULL REFERENCES institutions (institution_id),
    block_id                uuid        NOT NULL REFERENCES identity_blocks (block_id),
    session_id              uuid        NOT NULL REFERENCES verification_sessions (session_id),
    consent_id              uuid        NOT NULL,

    -- The live capture the template came from, and the evidence that it was
    -- live and was the verified person.
    capture_id              uuid        NOT NULL,
    liveness_evidence_id    uuid        NOT NULL REFERENCES evidence (evidence_id),
    match_evidence_id       uuid        NOT NULL REFERENCES evidence (evidence_id),
    -- Never a document photo and never an Aadhaar image (§30.10).
    source                  text        NOT NULL CHECK (source = 'LIVE_CAPTURE'),

    -- The template exists only inside this envelope, under the institution's
    -- biometric key. Emptied when the reference is destroyed.
    template_ct             bytea       NOT NULL,
    template_dek_id         text        NOT NULL REFERENCES wrapped_deks (dek_id),
    template_format         text        NOT NULL CHECK (template_format <> ''),
    template_quality_ppm    integer     NOT NULL CHECK (template_quality_ppm BETWEEN 0 AND 1000000),
    extractor_model_id      text        NOT NULL CHECK (extractor_model_id <> ''),
    extractor_model_version text        NOT NULL CHECK (extractor_model_version <> ''),
    provider_class          text        NOT NULL CHECK (provider_class IN ('STAND_IN', 'UNVALIDATED_MODEL', 'VALIDATED')),

    state                   text        NOT NULL,
    version                 integer     NOT NULL DEFAULT 1 CHECK (version > 0),
    enrolled_at             timestamptz NOT NULL DEFAULT now(),
    activated_at            timestamptz,
    expires_at              timestamptz,
    suspension_id           uuid,
    revocation_reason       text        CHECK (revocation_reason ~ '^[A-Z][A-Z0-9_]*$'),
    destroyed_at            timestamptz,
    updated_at              timestamptz NOT NULL DEFAULT now(),

    -- One reference per session (§30.10 NAT).
    CONSTRAINT holder_biometric_references_session_unique UNIQUE (session_id),
    -- The consent that permits it belongs to the same session.
    CONSTRAINT holder_biometric_references_consent_same_session FOREIGN KEY (consent_id, session_id)
        REFERENCES consents (consent_id, session_id),
    CONSTRAINT holder_biometric_references_activated_has_expiry CHECK (
        state NOT IN ('ACTIVE', 'SUSPENDED', 'EXPIRED', 'REVOKED')
        OR (activated_at IS NOT NULL AND expires_at IS NOT NULL)
    ),
    CONSTRAINT holder_biometric_references_suspended_names_suspension CHECK (
        (state = 'SUSPENDED') = (suspension_id IS NOT NULL)
    ),
    CONSTRAINT holder_biometric_references_revoked_has_reason CHECK (
        state <> 'REVOKED' OR revocation_reason IS NOT NULL
    ),
    -- A destroyed reference keeps no template bytes, not even encrypted ones.
    CONSTRAINT holder_biometric_references_destroyed_is_empty CHECK (
        (state = 'DESTROYED') = (destroyed_at IS NOT NULL) AND (state <> 'DESTROYED' OR length(template_ct) = 0)
    )
);

ALTER TABLE holder_biometric_references ADD CONSTRAINT holder_biometric_references_state_known CHECK (state IN ('ACTIVE', 'DESTROYED', 'ENROLLED', 'EXPIRED', 'REVOKED', 'SUSPENDED'));

CREATE INDEX holder_biometric_references_block ON holder_biometric_references (block_id) WHERE state <> 'DESTROYED';
CREATE INDEX holder_biometric_references_consent ON holder_biometric_references (consent_id) WHERE state <> 'DESTROYED';
CREATE INDEX holder_biometric_references_expiry ON holder_biometric_references (expires_at) WHERE state IN ('ACTIVE', 'SUSPENDED');
CREATE INDEX holder_biometric_references_destruction ON holder_biometric_references (updated_at) WHERE state IN ('EXPIRED', 'REVOKED');

-- Enrollment preconditions, held by the database as well as the service. A
-- template enrolled without consent, or from a capture that was not proven live
-- and the verified person, is the biometric failure this design exists to
-- prevent.
CREATE OR REPLACE FUNCTION ukyc_holder_biometric_references_admissible()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    c_type    text;
    c_state   text;
    c_live    boolean;
    s_subtype text;
    s_block   uuid;
    b_state   text;
    ok        boolean;
BEGIN
    SELECT consent_type, state, valid_until > now() INTO c_type, c_state, c_live
      FROM consents WHERE consent_id = NEW.consent_id;
    IF c_type IS DISTINCT FROM 'BIOMETRIC_REUSE_ENROLLMENT' OR c_state IS DISTINCT FROM 'GRANTED' OR NOT coalesce(c_live, false) THEN
        RAISE EXCEPTION 'enrollment needs a current BIOMETRIC_REUSE_ENROLLMENT consent'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'holder_biometric_references_consented';
    END IF;

    SELECT subtype, block_id INTO s_subtype, s_block FROM verification_sessions WHERE session_id = NEW.session_id;
    SELECT state INTO b_state FROM identity_blocks WHERE block_id = NEW.block_id;
    IF s_subtype IS DISTINCT FROM 'INITIAL' OR s_block IS DISTINCT FROM NEW.block_id OR b_state IS DISTINCT FROM 'PROVISIONAL' THEN
        RAISE EXCEPTION 'enrollment happens at initial KYC, for the session''s provisional block'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'holder_biometric_references_initial_kyc';
    END IF;

    SELECT count(*) = 2 INTO ok
      FROM evidence e
     WHERE e.session_id = NEW.session_id
       AND e.capture_id = NEW.capture_id
       AND e.result = 'PASS'
       AND e.state = 'ACTIVE'
       AND e.context = 'INITIAL_KYC'
       AND ((e.evidence_id = NEW.liveness_evidence_id AND e.evidence_type = 'LIVENESS')
         OR (e.evidence_id = NEW.match_evidence_id AND e.evidence_type = 'IDENTITY_MATCH'));
    IF NOT ok THEN
        RAISE EXCEPTION 'enrollment needs LIVENESS and IDENTITY_MATCH PASS on the same capture'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'holder_biometric_references_live_and_matched';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_holder_biometric_references_admissible
    BEFORE INSERT ON holder_biometric_references
    FOR EACH ROW EXECUTE FUNCTION ukyc_holder_biometric_references_admissible();

CREATE OR REPLACE FUNCTION ukyc_holder_biometric_references_core_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF ROW(OLD.reference_id, OLD.tenant_id, OLD.institution_id, OLD.block_id, OLD.session_id, OLD.consent_id,
           OLD.capture_id, OLD.liveness_evidence_id, OLD.match_evidence_id, OLD.source, OLD.template_dek_id,
           OLD.template_format, OLD.template_quality_ppm, OLD.extractor_model_id, OLD.extractor_model_version,
           OLD.provider_class, OLD.enrolled_at)
       IS DISTINCT FROM
       ROW(NEW.reference_id, NEW.tenant_id, NEW.institution_id, NEW.block_id, NEW.session_id, NEW.consent_id,
           NEW.capture_id, NEW.liveness_evidence_id, NEW.match_evidence_id, NEW.source, NEW.template_dek_id,
           NEW.template_format, NEW.template_quality_ppm, NEW.extractor_model_id, NEW.extractor_model_version,
           NEW.provider_class, NEW.enrolled_at)
    THEN
        RAISE EXCEPTION 'holder biometric reference % is immutable: only its lifecycle may change', OLD.reference_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- The template can be emptied on destruction and never replaced.
    IF NEW.template_ct IS DISTINCT FROM OLD.template_ct AND NOT (NEW.state = 'DESTROYED' AND length(NEW.template_ct) = 0) THEN
        RAISE EXCEPTION 'holder biometric reference % template can only be erased on destruction', OLD.reference_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_holder_biometric_references_core_immutable
    BEFORE UPDATE ON holder_biometric_references
    FOR EACH ROW EXECUTE FUNCTION ukyc_holder_biometric_references_core_immutable();

-- ---------------------------------------------------------------- privileges

GRANT SELECT, INSERT, UPDATE ON consents, holder_biometric_references TO ukyc_app;
REVOKE DELETE ON consents, holder_biometric_references FROM ukyc_app;

COMMIT;
