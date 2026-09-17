BEGIN;

DROP TABLE IF EXISTS holder_biometric_references;
DROP TABLE IF EXISTS consents;
DROP FUNCTION IF EXISTS ukyc_holder_biometric_references_core_immutable();
DROP FUNCTION IF EXISTS ukyc_holder_biometric_references_admissible();
DROP FUNCTION IF EXISTS ukyc_consents_core_immutable();

COMMIT;
