BEGIN;

-- Versions written under the wider rule are kept: a block version is
-- append-only, and a migration that ran backwards is no reason to destroy the
-- record of how a customer was onboarded. The narrower rule comes back for
-- anything written afterwards, which is what NOT VALID means here.
ALTER TABLE identity_block_versions DROP CONSTRAINT identity_block_versions_rests_on_something;
ALTER TABLE identity_block_versions ADD CONSTRAINT identity_block_versions_ovd_record_ids_check CHECK (
    cardinality(ovd_record_ids) > 0) NOT VALID;

COMMIT;
