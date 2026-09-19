-- Holder sessions (Phase 1B, Sprint 1.6 batch 3).
--
-- The transfer and everything it creates on the platform's side — codes it
-- issues, the holder session, and later the consent, challenges, authorization
-- and delivery — are the platform tenant's: audited in the platform's chain,
-- read by the relier only through its projection, and by the issuer not at
-- all. The share code alone is the issuer's.
--
-- Design references:
--   docs/phase-1/08-consent-authorization-revocation.md §24.1, §24.6
--   docs/phase-1/04-credential-and-presentation.md §15.12 (holder_session_id)

BEGIN;

-- A holder's session with one transfer, opened by redeeming its request code.
-- The token is a 256-bit secret in a cookie; only its SHA-256 is kept. It
-- belongs to the transfer's tenant, and its scope only ever grows.
CREATE TABLE holder_sessions (
    holder_session_id   uuid PRIMARY KEY,
    tenant_id           uuid        NOT NULL REFERENCES tenants (tenant_id),
    transfer_session_id uuid        NOT NULL UNIQUE REFERENCES credential_transfer_sessions (transfer_session_id),
    token_hash          bytea       NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    scope               text        NOT NULL CHECK (scope IN ('ENGAGED', 'SELECTED', 'VERIFIED_HOLDER')),
    created_at          timestamptz NOT NULL DEFAULT now(),
    last_seen_at        timestamptz NOT NULL DEFAULT now(),
    -- Idle expiry slides with use; the transfer's own expiry bounds it.
    idle_expires_at     timestamptz NOT NULL,
    expires_at          timestamptz NOT NULL,
    ended_at            timestamptz,
    CONSTRAINT holder_sessions_idle_within_life CHECK (idle_expires_at <= expires_at)
);

CREATE OR REPLACE FUNCTION ukyc_holder_sessions_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    rank_old integer := array_position(ARRAY['ENGAGED', 'SELECTED', 'VERIFIED_HOLDER'], OLD.scope);
    rank_new integer := array_position(ARRAY['ENGAGED', 'SELECTED', 'VERIFIED_HOLDER'], NEW.scope);
BEGIN
    IF ROW(OLD.holder_session_id, OLD.tenant_id, OLD.transfer_session_id, OLD.token_hash, OLD.created_at, OLD.expires_at)
       IS DISTINCT FROM
       ROW(NEW.holder_session_id, NEW.tenant_id, NEW.transfer_session_id, NEW.token_hash, NEW.created_at, NEW.expires_at)
    THEN
        RAISE EXCEPTION 'holder session % is bound to its transfer and token', OLD.holder_session_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF rank_new < rank_old THEN
        RAISE EXCEPTION 'holder session % scope only grows', OLD.holder_session_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.ended_at IS NOT NULL AND NEW.ended_at IS DISTINCT FROM OLD.ended_at THEN
        RAISE EXCEPTION 'holder session % has ended', OLD.holder_session_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_holder_sessions_guard BEFORE UPDATE ON holder_sessions
    FOR EACH ROW EXECUTE FUNCTION ukyc_holder_sessions_guard();

ALTER TABLE credential_transfer_sessions
    ADD COLUMN holder_session_id  uuid UNIQUE REFERENCES holder_sessions (holder_session_id),
    -- When the holder was verified: the line past which the relier may see more
    -- than IN_PROGRESS or NOT_COMPLETED (04 §15.6).
    ADD COLUMN holder_verified_at timestamptz;

-- A transfer and its request code are created in one unit, each naming the
-- other: the transfer's reference to its code is checked at commit.
ALTER TABLE credential_transfer_sessions ALTER CONSTRAINT credential_transfer_sessions_request_code_id_fkey
    DEFERRABLE INITIALLY DEFERRED;

GRANT SELECT, INSERT, UPDATE ON holder_sessions TO ukyc_app;
REVOKE DELETE ON holder_sessions FROM ukyc_app;

COMMIT;
