-- Subject reservation (docs/phase-1/02-identity-blocks-and-reliance-graph.md §7.2).
--
-- A session's duplicate check now claims the person for its provisional block
-- by giving the block the institution's lookup index, and the existing unique
-- index on (institution_id, lookup_index) is what makes that claim atomic. The
-- reservation has to be released when the session fails, or the person could
-- never be onboarded again; the database holds that rule, not only the code.

BEGIN;

ALTER TABLE identity_blocks ADD CONSTRAINT identity_blocks_discarded_has_no_index
    CHECK (state <> 'DISCARDED' OR lookup_index IS NULL);

COMMENT ON COLUMN identity_blocks.lookup_index IS
  'The institution-scoped duplicate-detection index. Held from the session''s duplicate check (a PROVISIONAL block''s reservation) through the block''s life, released on DISCARDED, dropped on PURGED. Unique per institution.';

COMMIT;
