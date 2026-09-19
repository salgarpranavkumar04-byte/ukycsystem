-- Issuance receipts (docs/phase-1/06-signatures-trust-registry-keys.md §21.2,
-- 04 §14.5 step 5). A CREDENTIAL_LOGGED entry records a credential's digest at
-- a log position; its receipt is the trust_log signature saying so, returned to
-- the issuer and embedded in the credential. The receipt is kept here, beside
-- its entry, so a retried request gets the same receipt, and so the trust
-- agent's signing log can be reconciled against every receipt it signed.

BEGIN;

CREATE TABLE registry_receipts (
    registry_id       text   NOT NULL,
    log_seq           bigint NOT NULL,
    -- SHA-256 of the credential's signing-object bytes. One credential, one
    -- receipt: a digest is logged once per registry.
    credential_digest bytea  NOT NULL CHECK (length(credential_digest) = 32),
    -- The trust_log signature over the receipt payload, exactly as signed.
    signed_bytes      bytea  NOT NULL,
    signature         bytea  NOT NULL CHECK (length(signature) = 64),
    signer_key_id     text   NOT NULL CHECK (signer_key_id <> ''),

    PRIMARY KEY (registry_id, log_seq),
    CONSTRAINT registry_receipts_digest_unique UNIQUE (registry_id, credential_digest),
    CONSTRAINT registry_receipts_of_an_entry FOREIGN KEY (registry_id, log_seq)
        REFERENCES registry_entries (registry_id, log_seq)
);

-- A receipt is only ever for a CREDENTIAL_LOGGED entry, and only for the
-- digest that entry logged.
CREATE OR REPLACE FUNCTION ukyc_registry_receipts_of_logged_credentials()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    kind   text;
    logged text;
BEGIN
    SELECT entry_type, body->>'credential_digest' INTO kind, logged
      FROM registry_entries WHERE registry_id = NEW.registry_id AND log_seq = NEW.log_seq;
    IF kind IS DISTINCT FROM 'CREDENTIAL_LOGGED'
       OR logged IS DISTINCT FROM rtrim(translate(encode(NEW.credential_digest, 'base64'), '+/', '-_'), '=') THEN
        RAISE EXCEPTION 'registry % entry % did not log this credential', NEW.registry_id, NEW.log_seq
            USING ERRCODE = 'check_violation', CONSTRAINT = 'registry_receipts_of_logged_credentials';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_registry_receipts_of_logged_credentials
    BEFORE INSERT ON registry_receipts
    FOR EACH ROW EXECUTE FUNCTION ukyc_registry_receipts_of_logged_credentials();

SELECT ukyc_make_append_only('registry_receipts');

GRANT SELECT ON registry_receipts TO ukyc_verifier, ukyc_audit_reader;

COMMIT;
