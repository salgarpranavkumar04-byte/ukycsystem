-- Delivered claims: the claims a relier was authorized to receive, in the
-- relier's own custody.
--
-- Design references:
--   docs/phase-1/07-encryption.md §22.11
--   docs/phase-1/04-credential-and-presentation.md §15.10
--   docs/phase-1/10-state-machines.md §30.17
--   docs/phase-1/11-events-audit-data-model-cache.md §33

BEGIN;

-- Written once, at materialisation: the openings of exactly the claims the
-- authorization names, re-encrypted under the RELIER's pii key. This is what
-- transfers custody — the issuer crypto-shredding its own copy later does not
-- reach into the relier's.
CREATE TABLE delivered_claims (
    delivery_id         uuid PRIMARY KEY REFERENCES deliveries (delivery_id),
    tenant_id           uuid        NOT NULL REFERENCES tenants (tenant_id),
    institution_id      uuid        NOT NULL REFERENCES institutions (institution_id),
    transfer_session_id uuid        NOT NULL UNIQUE REFERENCES credential_transfer_sessions (transfer_session_id),
    claims_ct           bytea       NOT NULL,
    claims_dek_id       text        NOT NULL REFERENCES wrapped_deks (dek_id),
    materialized_at     timestamptz NOT NULL DEFAULT now()
);

-- Nothing about a delivered claim ever changes: a second retrieval reads this
-- row, and a claim a relier holds is a claim it was given, not one it wrote.
SELECT ukyc_make_append_only('delivered_claims');

COMMIT;
