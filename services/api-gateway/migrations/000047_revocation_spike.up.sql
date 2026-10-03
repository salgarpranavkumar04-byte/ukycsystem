-- Finding an issuer's revocations quickly (P2.9, TH-19).
--
-- The spike check asks "how many credentials did this issuer revoke in the last
-- window, and how many in the one before" on a schedule. Without this it is a
-- scan of every status event ever written, and a detection job that is
-- expensive is a detection job somebody turns off.
BEGIN;

CREATE INDEX credential_status_events_revocations
    ON credential_status_events (tenant_id, at)
    WHERE status = 'REVOKED';

COMMIT;
