-- Epoch KEKs (P2.9, R-18).
--
-- One row per KEK version: when its epoch started, when the last live data key
-- wrapped under it was rewrapped forward, and when it was destroyed. A version
-- is retired only once it is drained and every backup that could hold a wrap
-- under it has aged out, so the dates are what that decision is made from —
-- and what an auditor asks for when told a purge is complete.

BEGIN;

CREATE TABLE kek_epochs (
    owner_institution_id uuid        NOT NULL REFERENCES institutions (institution_id),
    purpose              text        NOT NULL CHECK (purpose IN
                             ('pii', 'biometric', 'document', 'biometric_ephemeral')),
    kek_version          integer     NOT NULL CHECK (kek_version > 0),
    started_at           timestamptz NOT NULL DEFAULT now(),
    drained_at           timestamptz,
    retired_at           timestamptz,
    PRIMARY KEY (owner_institution_id, purpose, kek_version),
    CONSTRAINT kek_epochs_retired_after_drained CHECK (retired_at IS NULL OR drained_at IS NOT NULL)
);

GRANT SELECT, INSERT, UPDATE ON kek_epochs TO ukyc_app;
REVOKE DELETE ON kek_epochs FROM ukyc_app;

COMMIT;
