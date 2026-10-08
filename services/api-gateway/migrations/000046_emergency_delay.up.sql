-- The delay an emergency registration was made under, recorded with it (P2.9).
--
-- The registry is replayed by anyone who wants to check it: trust/projection.go
-- re-derives every key's state from the entries alone and refuses a log whose
-- activations do not follow its own rules. One of those rules is that a key on
-- the emergency path waits before it activates — and a delay that lived only in
-- the platform's configuration could not be checked by a replayer at all, nor
-- stop a platform lowering its delay afterwards to justify an activation that
-- was early when it happened.
--
-- So the delay travels with the registration. The entry says what it was, the
-- row keeps it, and both the activation gate and the replay read the same
-- number from the same place.
BEGIN;

ALTER TABLE signing_keys
    ADD COLUMN emergency_delay bigint NOT NULL DEFAULT 0 CHECK (emergency_delay >= 0);

-- A delay on a key that was not registered on the emergency path would be a
-- number nothing reads, and a reader would be right to wonder which rule
-- applied.
ALTER TABLE signing_keys ADD CONSTRAINT signing_keys_delay_only_on_emergency
    CHECK (emergency_path OR emergency_delay = 0);

COMMIT;
