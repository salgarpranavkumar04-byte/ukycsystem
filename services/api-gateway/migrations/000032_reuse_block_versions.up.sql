-- A block version rests on documents or on a delivery (02 §7.1, §8.5).
--
-- Until now every version named at least one verified document, because every
-- block was verified by the institution that holds it. A block onboarded by
-- reuse holds claims the holder disclosed to it and no documents of its own:
-- its provenance is the CREDENTIAL_REUSE evidence, and the delivery recorded in
-- its link's basis.
--
-- Which of the two applies is the block's origin, enforced where the origin is
-- known (identityblock.validateVersionRequest). What the database keeps is the
-- part it can see: no version rests on nothing at all.

BEGIN;

ALTER TABLE identity_block_versions DROP CONSTRAINT identity_block_versions_ovd_record_ids_check;
ALTER TABLE identity_block_versions ADD CONSTRAINT identity_block_versions_rests_on_something CHECK (
    cardinality(ovd_record_ids) > 0 OR cardinality(evidence_ids) > 0);

COMMIT;
