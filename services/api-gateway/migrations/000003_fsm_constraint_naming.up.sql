-- Name the state CHECK constraints by convention so they can be compared with
-- the Go transition tables.
--
-- 000002 declared the institution state CHECK inline, which left Postgres to
-- name it institutions_state_check. The schema parity test looks the constraint
-- up by a predictable name (<table>_<column>_known, matching
-- fsm.Binding.ConstraintName) so that a missing constraint fails loudly instead
-- of being silently skipped.
--
-- Renaming in a new migration rather than editing 000002 keeps applied
-- migrations immutable, which is the habit worth having before anything is
-- deployed anywhere.

BEGIN;

ALTER TABLE institutions RENAME CONSTRAINT institutions_state_check TO institutions_state_known;

COMMIT;
