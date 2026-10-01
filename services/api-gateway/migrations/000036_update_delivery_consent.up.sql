-- The holder's standing permission to receive updates (18 §G.3, OD-19).
--
-- When a holder consents to a transfer they may also allow the relier to be
-- given the *successor* of that credential, for the same purpose and the same
-- claims, until an expiry they are told. It is off unless the holder chooses
-- it: without it, a relier that is told a credential changed must ask the
-- customer to present the new one.
--
-- It is a consent of its own, not a flag on the disclosure consent, because it
-- is a different permission with a different life: the disclosure is consumed
-- by one delivery, and this one stands until it expires or is withdrawn.

BEGIN;

ALTER TABLE consents DROP CONSTRAINT consents_consent_type_check;
ALTER TABLE consents ADD CONSTRAINT consents_consent_type_check CHECK (consent_type IN (
    'BIOMETRIC_REUSE_ENROLLMENT', 'SOURCE_DOCUMENT_FETCH', 'BIOMETRIC_AUTH', 'TRANSFER_DISCLOSURE',
    'UPDATE_DELIVERY'));

-- One consent of each type per transfer, rather than one consent per transfer:
-- the disclosure and the standing permission are given together, in the same
-- holder session, about the same presentation.
ALTER TABLE consents DROP CONSTRAINT consents_transfer_session_id_key;
ALTER TABLE consents ADD CONSTRAINT consents_transfer_type_unique UNIQUE (transfer_session_id, consent_type);

-- Both transfer-bound types are drafted, captured, granted and withdrawn, and
-- both carry the artefact the holder was shown.
ALTER TABLE consents DROP CONSTRAINT consents_bound_to_one_session;
ALTER TABLE consents ADD CONSTRAINT consents_bound_to_one_session CHECK (
    CASE WHEN consent_type IN ('TRANSFER_DISCLOSURE', 'UPDATE_DELIVERY')
         THEN transfer_session_id IS NOT NULL AND session_id IS NULL AND artefact IS NOT NULL
              AND artefact_digest IS NOT NULL
         ELSE session_id IS NOT NULL AND transfer_session_id IS NULL AND artefact IS NULL
              AND granted_by IS NOT NULL AND granted_at IS NOT NULL
    END
);
ALTER TABLE consents DROP CONSTRAINT consents_captured_has_time;
ALTER TABLE consents ADD CONSTRAINT consents_captured_has_time CHECK (
    consent_type NOT IN ('TRANSFER_DISCLOSURE', 'UPDATE_DELIVERY')
    OR state IN ('REQUESTED', 'DENIED', 'EXPIRED') OR captured_at IS NOT NULL
);
ALTER TABLE consents DROP CONSTRAINT consents_transfer_states;
ALTER TABLE consents ADD CONSTRAINT consents_transfer_states CHECK (
    consent_type IN ('TRANSFER_DISCLOSURE', 'UPDATE_DELIVERY')
    OR state NOT IN ('REQUESTED', 'CAPTURED', 'DENIED', 'WITHDRAWN')
);

-- A standing permission is not consumed by being used: it is used again for
-- the next change, until it expires or the holder withdraws it.
ALTER TABLE consents DROP CONSTRAINT consents_consumed_names_consumer;
ALTER TABLE consents ADD CONSTRAINT consents_consumed_names_consumer CHECK (
    (state IN ('CONSUMED', 'WITHDRAWN')) = (consumed_by IS NOT NULL AND consumed_at IS NOT NULL)
    OR consent_type = 'UPDATE_DELIVERY'
);
ALTER TABLE consents ADD CONSTRAINT consents_standing_not_consumed CHECK (
    consent_type <> 'UPDATE_DELIVERY' OR state <> 'CONSUMED'
);

-- What the relier may be given under it: the claims the holder allowed, which
-- are the claims that presentation disclosed and no others.
ALTER TABLE consents ADD COLUMN standing_claims text[];
ALTER TABLE consents ADD CONSTRAINT consents_standing_has_claims CHECK (
    consent_type <> 'UPDATE_DELIVERY' OR cardinality(standing_claims) > 0
);

COMMIT;
