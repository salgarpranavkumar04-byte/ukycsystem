-- Corrections to the trust registry found in the Sprint 1.4 correctness pass.
--
-- Design references:
--   docs/phase-1/06-signatures-trust-registry-keys.md §21.2 (signing key record), §21.4, §26.2
--   docs/phase-1/10-state-machines.md §30.2
--
-- 1. One key, one owner, one purpose: an institution's admin key may not
--    share its public key, or its key id, with any other registry key. The
--    registry checks both under its head lock; this index holds the public
--    key on its own. (Key ids are not indexed: earlier test runs left
--    duplicate admin key ids in development databases.)
-- 2. An institution rotates its institution_admin key through the key
--    lifecycle (§26.2): registered with the old admin key's co-signature,
--    activated by governance.
-- 3. The emergency path — a key replacing a working one without that key's
--    continuity signature — is recorded on the key (§21.4 step 5). Its
--    rotation delay is modelled, and enforced from Phase 2.
-- 4. The key record names the hash of the latest entry about it (§21.2).

BEGIN;

CREATE UNIQUE INDEX institutions_admin_public_key_unique ON institutions (registry_id, admin_public_key)
    WHERE registry_id IS NOT NULL;

ALTER TABLE signing_keys DROP CONSTRAINT signing_keys_purpose_check;
ALTER TABLE signing_keys ADD CONSTRAINT signing_keys_purpose_allowed
    CHECK (purpose IN ('credential_signing', 'status_signing', 'institution_admin'));

ALTER TABLE signing_keys
    ADD COLUMN emergency_path  boolean NOT NULL DEFAULT false,
    ADD COLUMN last_entry_hash bytea CHECK (last_entry_hash IS NULL OR length(last_entry_hash) = 32);

COMMIT;
