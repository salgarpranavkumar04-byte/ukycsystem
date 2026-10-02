-- What the holder's own device approved for this presentation (P2.4).
--
-- Recorded against the transfer because that is what it is about, and read by
-- the authorization so the receipt can carry it. The *binding* is stored, not
-- the signature: a relier recomputes the binding from the receipt's own fields
-- and compares, which is what makes the receipt checkable rather than merely
-- signed.
--
-- The device key's identifier is stored here and never leaves the platform. A
-- key id shared between relying institutions would correlate them, which is
-- the thing the reliance design spends its effort avoiding.

BEGIN;

ALTER TABLE credential_transfer_sessions
    ADD COLUMN device_key_id         uuid,
    ADD COLUMN device_user_verified  boolean,
    ADD COLUMN device_binding        bytea,
    ADD COLUMN device_asserted_at    timestamptz;

-- All four together or none: a proof with no binding proves nothing in
-- particular, and a binding with no proof is a claim nobody made.
ALTER TABLE credential_transfer_sessions
    ADD CONSTRAINT credential_transfer_sessions_device_proof_whole CHECK (
        (device_key_id IS NULL AND device_user_verified IS NULL
         AND device_binding IS NULL AND device_asserted_at IS NULL)
        OR (device_key_id IS NOT NULL AND device_user_verified IS NOT NULL
            AND device_binding IS NOT NULL AND device_asserted_at IS NOT NULL));

-- A device that proved only possession is not a holder binding: OD-25's
-- exemption from the biometric capture rests on the person being verified.
ALTER TABLE credential_transfer_sessions
    ADD CONSTRAINT credential_transfer_sessions_device_verified CHECK (
        device_user_verified IS NULL OR device_user_verified);

COMMIT;
