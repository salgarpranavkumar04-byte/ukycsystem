BEGIN;

DELETE FROM consents WHERE consent_type = 'UPDATE_DELIVERY';

ALTER TABLE consents DROP CONSTRAINT consents_standing_has_claims;
ALTER TABLE consents DROP COLUMN standing_claims;
ALTER TABLE consents DROP CONSTRAINT consents_standing_not_consumed;

ALTER TABLE consents DROP CONSTRAINT consents_consumed_names_consumer;
ALTER TABLE consents ADD CONSTRAINT consents_consumed_names_consumer CHECK (
    (state IN ('CONSUMED', 'WITHDRAWN')) = (consumed_by IS NOT NULL AND consumed_at IS NOT NULL)
);

ALTER TABLE consents DROP CONSTRAINT consents_transfer_states;
ALTER TABLE consents ADD CONSTRAINT consents_transfer_states CHECK (
    consent_type = 'TRANSFER_DISCLOSURE' OR state NOT IN ('REQUESTED', 'CAPTURED', 'DENIED', 'WITHDRAWN')
);
ALTER TABLE consents DROP CONSTRAINT consents_captured_has_time;
ALTER TABLE consents ADD CONSTRAINT consents_captured_has_time CHECK (
    consent_type <> 'TRANSFER_DISCLOSURE' OR state IN ('REQUESTED', 'DENIED', 'EXPIRED')
    OR captured_at IS NOT NULL
);
ALTER TABLE consents DROP CONSTRAINT consents_bound_to_one_session;
ALTER TABLE consents ADD CONSTRAINT consents_bound_to_one_session CHECK (
    CASE WHEN consent_type = 'TRANSFER_DISCLOSURE'
         THEN transfer_session_id IS NOT NULL AND session_id IS NULL AND artefact IS NOT NULL
              AND artefact_digest IS NOT NULL
         ELSE session_id IS NOT NULL AND transfer_session_id IS NULL AND artefact IS NULL
              AND granted_by IS NOT NULL AND granted_at IS NOT NULL
    END
);

ALTER TABLE consents DROP CONSTRAINT consents_transfer_type_unique;
ALTER TABLE consents ADD CONSTRAINT consents_transfer_session_id_key UNIQUE (transfer_session_id);

ALTER TABLE consents DROP CONSTRAINT consents_consent_type_check;
ALTER TABLE consents ADD CONSTRAINT consents_consent_type_check CHECK (consent_type IN (
    'BIOMETRIC_REUSE_ENROLLMENT', 'SOURCE_DOCUMENT_FETCH', 'BIOMETRIC_AUTH', 'TRANSFER_DISCLOSURE'));

COMMIT;
