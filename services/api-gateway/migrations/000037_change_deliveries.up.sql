-- What a relier was given under a standing permission (18 §G.3).
--
-- A transfer's delivery is one per presentation, and this is not one: it is the
-- successor of a credential the relier already holds, handed over because the
-- holder said in advance that it could be. It therefore gets its own record,
-- with the same shape of accountability — who was given what, under which
-- permission, and when custody moved.

BEGIN;

CREATE TABLE change_deliveries (
    change_delivery_id uuid PRIMARY KEY,
    tenant_id          uuid        NOT NULL REFERENCES tenants (tenant_id),
    -- One delivery per notification: the news is answered once.
    notification_id    uuid        NOT NULL UNIQUE REFERENCES change_notifications (notification_id),
    link_id            uuid        NOT NULL REFERENCES reliance_links (link_id),
    relier_institution_id uuid     NOT NULL REFERENCES institutions (institution_id),
    -- The standing permission it rests on, and the credential it delivered.
    consent_id         uuid        NOT NULL REFERENCES consents (consent_id),
    credential_id      uuid        NOT NULL REFERENCES credentials (credential_id),
    lineage_seq        integer     NOT NULL CHECK (lineage_seq > 0),
    -- Claim names, and the claims themselves in the relier's own custody.
    claims             text[]      NOT NULL CHECK (cardinality(claims) > 0),
    claims_ct          bytea       NOT NULL,
    claims_dek_id      text        NOT NULL REFERENCES wrapped_deks (dek_id),
    delivered_at       timestamptz NOT NULL DEFAULT now()
);
SELECT ukyc_make_append_only('change_deliveries');

CREATE INDEX change_deliveries_by_link ON change_deliveries (link_id, lineage_seq);

COMMIT;
