BEGIN;

DROP TABLE IF EXISTS registry_receipts;
DROP FUNCTION IF EXISTS ukyc_registry_receipts_of_logged_credentials();

COMMIT;
