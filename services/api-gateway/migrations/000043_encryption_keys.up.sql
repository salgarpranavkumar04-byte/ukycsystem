-- An institution's encryption key lives with its other keys (P2.2, §21.1).
--
-- The table is called signing_keys and this key signs nothing, which is a
-- naming debt taken deliberately rather than by accident. The alternative was a
-- parallel table duplicating the whole key lifecycle — registration, activation,
-- rotation, revocation, the compromise window, the registry entries that justify
-- each step — for one purpose that needs every one of them unchanged.
--
-- Sharing the table also makes one thing right for free: when an institution is
-- revoked, cascadeKeys revokes *every* open key it has. An encryption key in a
-- table of its own would have been missed, and deliveries would have gone on
-- being sealed to the key of a revoked institution.
BEGIN;

ALTER TABLE signing_keys DROP CONSTRAINT signing_keys_purpose_allowed;
ALTER TABLE signing_keys ADD CONSTRAINT signing_keys_purpose_allowed
    CHECK (purpose IN ('credential_signing', 'status_signing', 'institution_admin', 'hpke_encryption'));

-- X25519 if and only if hpke_encryption. Written as an equivalence rather than
-- two permissive checks, so neither a signing key with a KEM algorithm nor an
-- encryption key claiming Ed25519 can be stored.
ALTER TABLE signing_keys DROP CONSTRAINT signing_keys_alg_check;
ALTER TABLE signing_keys ADD CONSTRAINT signing_keys_alg_matches_purpose
    CHECK (alg IN ('Ed25519', 'X25519') AND (alg = 'X25519') = (purpose = 'hpke_encryption'));

-- One public key, one registration.
--
-- An Ed25519 public key is 32 bytes and every 32-byte string is a valid X25519
-- public key, so nothing in the encoding distinguishes them and no amount of
-- parsing can. What can be checked is whether a key is already something else:
-- registering the same bytes twice — as a signing key and an encryption key, or
-- for two institutions — is the cross-protocol mistake the purpose table exists
-- to prevent, and the database now refuses it outright.
CREATE UNIQUE INDEX signing_keys_public_key_once ON signing_keys (registry_id, public_key);

COMMIT;
