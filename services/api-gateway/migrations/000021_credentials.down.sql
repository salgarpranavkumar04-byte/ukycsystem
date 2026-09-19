BEGIN;

DROP TABLE IF EXISTS status_list_versions;
DROP TABLE IF EXISTS status_list_allocations;
DROP TABLE IF EXISTS status_lists;
DROP TABLE IF EXISTS credential_evidence;
DROP TABLE IF EXISTS credential_documents;
DROP TABLE IF EXISTS credential_disclosures;
DROP TABLE IF EXISTS credential_status_events;
DROP TABLE IF EXISTS credentials;
DROP TABLE IF EXISTS issuance_jobs;
DROP FUNCTION IF EXISTS ukyc_credentials_immutable();
DROP FUNCTION IF EXISTS ukyc_credentials_from_a_receipted_job();

COMMIT;
