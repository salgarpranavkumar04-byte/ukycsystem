-- Holder device keys: the holder's own passkey, and the proof it gave (P2.4,
-- ADR-020's DEVICE_KEY method).
--
-- Why this table exists at all: in Phase 1 the *platform* signs the
-- presentation binding, so the honest answer to "what stops uKYC from
-- impersonating a customer?" was "the audit chain makes it detectable". A key
-- held on the holder's own device changes the answer: the platform can forge a
-- record, but not a signature from a key it has never held.
--
-- What a key is bound to: a credential **lineage**, not a person. The platform
-- has no person-level identity by design, and inventing one here would undo
-- that. A holder enrols once per lineage and can then prove it on every later
-- presentation of that lineage.
--
-- Where it lives: the platform's own tenant. The holder channel is the
-- platform's, and an institution has no business reading which devices a
-- person holds — least of all the issuer, which must not learn that a
-- presentation happened at all.

BEGIN;

CREATE TABLE holder_device_keys (
    device_key_id        uuid PRIMARY KEY,
    tenant_id            uuid        NOT NULL REFERENCES tenants (tenant_id),
    -- The lineage this key speaks for. Not a foreign key to credentials: a
    -- lineage outlives any one credential in it, which is the point of
    -- re-issuance.
    credential_lineage_id uuid       NOT NULL,
    -- The authenticator's own handle, and the public half of its key. A copy
    -- of this table authenticates nobody.
    credential_id        bytea       NOT NULL,
    public_key           bytea       NOT NULL,
    aaguid               bytea,
    -- The authenticator's counter. It only ever moves forward; a value that
    -- went backwards is a cloned device or a replay, and is refused.
    sign_count           bigint      NOT NULL DEFAULT 0,
    -- Whether the authenticator checked the *person* rather than merely being
    -- present. OD-25's exemption from the biometric capture turns on this, so
    -- a key without it is never stored.
    user_verified        boolean     NOT NULL,
    transports           text[]      NOT NULL DEFAULT '{}',
    state                text        NOT NULL,
    registered_at        timestamptz NOT NULL DEFAULT now(),
    last_asserted_at     timestamptz,
    revoked_at           timestamptz,
    revocation_reason    text,
    version              integer     NOT NULL DEFAULT 1,
    updated_at           timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT holder_device_keys_state_known
        CHECK (state IN ('ACTIVE', 'REVOKED')),
    -- A key that proves only possession is not evidence about a person.
    CONSTRAINT holder_device_keys_verified
        CHECK (user_verified),
    CONSTRAINT holder_device_keys_revoked_has_reason
        CHECK ((state = 'REVOKED') = (revoked_at IS NOT NULL)
               AND (revoked_at IS NULL OR revocation_reason IS NOT NULL))
);

-- One authenticator is enrolled once: the platform must always be able to say
-- which key answered.
CREATE UNIQUE INDEX holder_device_keys_credential_unique
    ON holder_device_keys (credential_lineage_id, credential_id);
CREATE INDEX holder_device_keys_lineage
    ON holder_device_keys (credential_lineage_id) WHERE state = 'ACTIVE';

-- An outstanding WebAuthn challenge.
--
-- The server-side half is stored here and never given to the browser: a
-- challenge the browser could choose is no challenge. It is single use and
-- short-lived, because a challenge that can be collected now and answered
-- later is a credential.
CREATE TABLE holder_device_challenges (
    challenge_id        uuid PRIMARY KEY,
    tenant_id           uuid        NOT NULL REFERENCES tenants (tenant_id),
    transfer_session_id uuid        NOT NULL,
    -- REGISTRATION or ASSERTION: a registration challenge must not be
    -- answerable as a proof of an existing key, or enrolling a device would
    -- be a way to pass a verification.
    kind                text        NOT NULL,
    session_blob        bytea       NOT NULL,
    state               text        NOT NULL,
    issued_at           timestamptz NOT NULL DEFAULT now(),
    respond_by          timestamptz NOT NULL,
    redeemed_at         timestamptz,
    version             integer     NOT NULL DEFAULT 1,
    updated_at          timestamptz NOT NULL DEFAULT now(),

    -- Not named *_kind_known: that spelling is reserved for the state
    -- constraints generated from a registered machine, and a kind is an enum
    -- rather than a state.
    CONSTRAINT holder_device_challenges_kind_is_one_of
        CHECK (kind IN ('REGISTRATION', 'ASSERTION')),
    CONSTRAINT holder_device_challenges_state_known
        CHECK (state IN ('ISSUED', 'REDEEMED', 'EXPIRED')),
    CONSTRAINT holder_device_challenges_redeemed_has_time
        CHECK ((state = 'REDEEMED') = (redeemed_at IS NOT NULL))
);

-- At most one challenge outstanding per transfer and kind: two live challenges
-- would let a holder answer the older one after seeing the newer.
CREATE UNIQUE INDEX holder_device_challenges_one_live
    ON holder_device_challenges (transfer_session_id, kind) WHERE state = 'ISSUED';

CREATE TRIGGER trg_holder_device_keys_updated_at BEFORE UPDATE ON holder_device_keys
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();
CREATE TRIGGER trg_holder_device_challenges_updated_at BEFORE UPDATE ON holder_device_challenges
    FOR EACH ROW EXECUTE FUNCTION ukyc_set_updated_at();

-- No DELETE: a device key that was revoked, and a challenge that was answered,
-- are part of how a past presentation can be accounted for.
GRANT SELECT, INSERT, UPDATE ON holder_device_keys, holder_device_challenges TO ukyc_app;
REVOKE DELETE ON holder_device_keys, holder_device_challenges FROM ukyc_app;

COMMIT;
