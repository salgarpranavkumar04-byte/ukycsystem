-- A relier can verify the government signature itself (Phase 2B step 1, ADR-027).
--
-- Two things were missing. A verified document's identity was recorded only as
-- a keyed HMAC of the staged material, which nobody but the platform can
-- recompute; and the government keys that sign source documents were a table
-- the migrator edited, never written to the trust registry, so a relier had no
-- way to learn them except by asking us.

BEGIN;

-- SHA-256 of exactly the bytes the government signed, and the key that signed
-- them. Anyone holding the document recomputes the first and checks the second
-- against the registry. Null for documents received before this migration.
ALTER TABLE ovd_records
    ADD COLUMN source_document_digest bytea CHECK (source_document_digest IS NULL OR length(source_document_digest) = 32),
    ADD COLUMN document_issuer_key_id text;

-- The trust list becomes a projection of the registry: a government key is
-- added or revoked only together with the signed DOCUMENT_ISSUER_KEY_CHANGED
-- entry that records it, in one unit, by a governance principal. The runtime
-- role therefore writes it — but only ever inside that unit.
ALTER TABLE document_issuer_keys
    ADD COLUMN registered_log_seq bigint CHECK (registered_log_seq IS NULL OR registered_log_seq > 0),
    ADD COLUMN revoked_log_seq    bigint CHECK (revoked_log_seq IS NULL OR revoked_log_seq > 0);

GRANT INSERT, UPDATE ON document_issuer_keys TO ukyc_app;

COMMIT;
