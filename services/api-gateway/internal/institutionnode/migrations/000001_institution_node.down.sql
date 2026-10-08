BEGIN;
DROP TABLE inst_release_nonces, inst_capture_grants, inst_captures, inst_verification_attestations,
    inst_credential_openings, inst_credentials, inst_block_claims, inst_document_claims, inst_documents,
    inst_kyc_records, inst_accounts, inst_customers;
COMMIT;
