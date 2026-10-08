BEGIN;

DROP INDEX signing_keys_public_key_once;

-- Narrowing back fails if any encryption key has been registered, which is
-- correct: there is nowhere else for those rows to live.
ALTER TABLE signing_keys DROP CONSTRAINT signing_keys_alg_matches_purpose;
ALTER TABLE signing_keys ADD CONSTRAINT signing_keys_alg_check CHECK (alg = 'Ed25519');

ALTER TABLE signing_keys DROP CONSTRAINT signing_keys_purpose_allowed;
ALTER TABLE signing_keys ADD CONSTRAINT signing_keys_purpose_allowed
    CHECK (purpose IN ('credential_signing', 'status_signing', 'institution_admin'));

COMMIT;
