BEGIN;
REVOKE INSERT, UPDATE ON document_issuer_keys FROM ukyc_app;
ALTER TABLE document_issuer_keys DROP COLUMN revoked_log_seq, DROP COLUMN registered_log_seq;
ALTER TABLE ovd_records DROP COLUMN document_issuer_key_id, DROP COLUMN source_document_digest;
COMMIT;
