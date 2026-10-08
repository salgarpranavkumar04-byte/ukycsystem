BEGIN;

DROP TABLE IF EXISTS deliveries;
DROP TABLE IF EXISTS authorizations;
DROP FUNCTION IF EXISTS ukyc_authorizations_immutable();

DELETE FROM consents WHERE consent_type = 'TRANSFER_DISCLOSURE';
DROP INDEX IF EXISTS consents_transfer_expiry;
ALTER TABLE consents
    DROP CONSTRAINT IF EXISTS consents_bound_to_one_session,
    DROP CONSTRAINT IF EXISTS consents_granted_has_grant,
    DROP CONSTRAINT IF EXISTS consents_captured_has_time,
    DROP CONSTRAINT IF EXISTS consents_denied_has_time,
    DROP CONSTRAINT IF EXISTS consents_withdrawn_has_time,
    DROP CONSTRAINT IF EXISTS consents_transfer_states,
    DROP CONSTRAINT IF EXISTS consents_consumed_names_consumer,
    DROP CONSTRAINT IF EXISTS consents_state_known,
    DROP CONSTRAINT IF EXISTS consents_consent_type_check;
ALTER TABLE consents
    DROP COLUMN IF EXISTS transfer_session_id,
    DROP COLUMN IF EXISTS artefact,
    DROP COLUMN IF EXISTS artefact_digest,
    DROP COLUMN IF EXISTS captured_at,
    DROP COLUMN IF EXISTS denied_at,
    DROP COLUMN IF EXISTS withdrawn_at,
    ALTER COLUMN session_id SET NOT NULL,
    ALTER COLUMN granted_by SET NOT NULL,
    ALTER COLUMN granted_at SET NOT NULL;
ALTER TABLE consents
    ADD CONSTRAINT consents_consent_type_check CHECK (consent_type IN (
        'BIOMETRIC_REUSE_ENROLLMENT', 'SOURCE_DOCUMENT_FETCH', 'BIOMETRIC_AUTH')),
    ADD CONSTRAINT consents_consumed_names_consumer CHECK (
        (state = 'CONSUMED') = (consumed_by IS NOT NULL AND consumed_at IS NOT NULL)),
    ADD CONSTRAINT consents_state_known CHECK (state IN ('CONSUMED', 'EXPIRED', 'GRANTED', 'REVOKED'));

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

DROP TABLE IF EXISTS capture_challenges;
DROP FUNCTION IF EXISTS ukyc_capture_challenges_immutable();
ALTER TABLE credential_transfer_sessions DROP COLUMN IF EXISTS request_code_id, DROP COLUMN IF EXISTS share_code_id;
DROP TABLE IF EXISTS share_codes;
DROP TABLE IF EXISTS request_codes;
DROP FUNCTION IF EXISTS ukyc_tokens_immutable();
DROP TABLE IF EXISTS credential_transfer_sessions;
DROP FUNCTION IF EXISTS ukyc_credential_transfer_sessions_request_immutable();

COMMIT;
