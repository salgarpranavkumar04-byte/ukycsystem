-- Trust registry log and checkpoints.
--
-- Design references:
--   docs/phase-1/06-signatures-trust-registry-keys.md §21.2–21.3
--   docs/phase-1/10-state-machines.md §30.3
--
-- One append-only log per trust domain (registry_id), with a gapless log_seq.
-- Institution events, key events, root certifications, issuance receipts and
-- status-list publications all share it, so "was this credential logged
-- before the key was compromised?" is a comparison of integers, not clocks.
--
-- The database admits only a true chain: the next sequence number, the
-- previous entry's hash, and an entry hash computed from those. It cannot check
-- the JCS body digest or the registry_ops signature; the chain verifier does
-- both, from the rows alone.

BEGIN;

CREATE TABLE registry_entries (
    -- The trust domain. Every signed payload names it, so one deployment's
    -- entries cannot be replayed as another's.
    registry_id     text        NOT NULL CHECK (registry_id ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    log_seq         bigint      NOT NULL CHECK (log_seq > 0),
    entry_type      text        NOT NULL CHECK (entry_type IN (
                        'ROOT_CERTIFICATION', 'INSTITUTION_REGISTERED', 'INSTITUTION_STATUS_CHANGED',
                        'INSTITUTION_CAPABILITY_CHANGED', 'KEY_REGISTERED', 'KEY_ACTIVATED', 'KEY_REJECTED',
                        'KEY_RETIRING', 'KEY_RETIRED', 'KEY_REVOKED', 'CREDENTIAL_LOGGED',
                        'STATUS_LIST_PUBLISHED', 'DOCUMENT_ISSUER_KEY_CHANGED')),
    -- The body as appended; body_digest is SHA-256 of its JCS form.
    body            jsonb       NOT NULL CHECK (jsonb_typeof(body) = 'object'),
    body_digest     bytea       NOT NULL CHECK (length(body_digest) = 32),
    prev_entry_hash bytea       NOT NULL CHECK (length(prev_entry_hash) = 32),
    entry_hash      bytea       NOT NULL CHECK (length(entry_hash) = 32),

    -- The registry_ops signature over {registry_id, log_seq, prev_entry_hash,
    -- entry_type, body_digest}, exactly as signed.
    signed_bytes    bytea       NOT NULL,
    signature       bytea       NOT NULL CHECK (length(signature) = 64),
    signer_key_id   text        NOT NULL CHECK (signer_key_id <> ''),
    appended_at     timestamptz NOT NULL DEFAULT now(),

    PRIMARY KEY (registry_id, log_seq),
    CONSTRAINT registry_entries_hash_unique UNIQUE (registry_id, entry_hash)
);

-- Root certifications are read on every append (is the signer certified?)
-- and by every verifier; they are few, and this finds them without a scan.
CREATE INDEX registry_entries_by_type ON registry_entries (registry_id, entry_type, log_seq);

CREATE OR REPLACE FUNCTION ukyc_registry_entries_admissible()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    prev_seq  bigint;
    prev_hash bytea;
BEGIN
    SELECT log_seq, entry_hash INTO prev_seq, prev_hash
      FROM registry_entries WHERE registry_id = NEW.registry_id
     ORDER BY log_seq DESC LIMIT 1;
    IF NEW.log_seq <> coalesce(prev_seq, 0) + 1 THEN
        RAISE EXCEPTION 'registry % entry % does not follow entry %', NEW.registry_id, NEW.log_seq, coalesce(prev_seq, 0)
            USING ERRCODE = 'check_violation', CONSTRAINT = 'registry_entries_gapless';
    END IF;
    IF NEW.prev_entry_hash IS DISTINCT FROM coalesce(prev_hash, decode(repeat('00', 32), 'hex')) THEN
        RAISE EXCEPTION 'registry % entry % does not chain from the entry before it', NEW.registry_id, NEW.log_seq
            USING ERRCODE = 'check_violation', CONSTRAINT = 'registry_entries_chained';
    END IF;
    -- entry_hash(n) = SHA-256(entry_hash(n-1) || u64be(log_seq) || entry_type || body_digest)
    IF NEW.entry_hash IS DISTINCT FROM sha256(
        NEW.prev_entry_hash || int8send(NEW.log_seq) || convert_to(NEW.entry_type, 'UTF8') || NEW.body_digest) THEN
        RAISE EXCEPTION 'registry % entry % hash is not the hash of its contents', NEW.registry_id, NEW.log_seq
            USING ERRCODE = 'check_violation', CONSTRAINT = 'registry_entries_hash_matches';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_registry_entries_admissible
    BEFORE INSERT ON registry_entries
    FOR EACH ROW EXECUTE FUNCTION ukyc_registry_entries_admissible();

SELECT ukyc_make_append_only('registry_entries');

CREATE TABLE registry_checkpoints (
    registry_id    text        NOT NULL,
    checkpoint_seq bigint      NOT NULL CHECK (checkpoint_seq > 0),
    -- The last entry covered; the log's head at signing.
    tree_size      bigint      NOT NULL CHECK (tree_size > 0),
    head_hash      bytea       NOT NULL CHECK (length(head_hash) = 32),
    issued_at      timestamptz NOT NULL,
    signed_bytes   bytea       NOT NULL,
    signature      bytea       NOT NULL CHECK (length(signature) = 64),
    signer_key_id  text        NOT NULL CHECK (signer_key_id <> ''),

    PRIMARY KEY (registry_id, checkpoint_seq),
    CONSTRAINT registry_checkpoints_tree_size_unique UNIQUE (registry_id, tree_size),
    CONSTRAINT registry_checkpoints_cover_an_entry FOREIGN KEY (registry_id, tree_size)
        REFERENCES registry_entries (registry_id, log_seq)
);

CREATE OR REPLACE FUNCTION ukyc_registry_checkpoints_admissible()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    prev_seq  bigint;
    prev_size bigint;
    actual    bytea;
BEGIN
    SELECT checkpoint_seq, tree_size INTO prev_seq, prev_size
      FROM registry_checkpoints WHERE registry_id = NEW.registry_id
     ORDER BY checkpoint_seq DESC LIMIT 1;
    IF NEW.checkpoint_seq <> coalesce(prev_seq, 0) + 1 THEN
        RAISE EXCEPTION 'registry % checkpoint % does not follow checkpoint %', NEW.registry_id, NEW.checkpoint_seq, coalesce(prev_seq, 0)
            USING ERRCODE = 'check_violation', CONSTRAINT = 'registry_checkpoints_consecutive';
    END IF;
    IF NEW.tree_size <= coalesce(prev_size, 0) THEN
        RAISE EXCEPTION 'registry % checkpoint % covers entry %, not beyond the previous checkpoint''s %',
            NEW.registry_id, NEW.checkpoint_seq, NEW.tree_size, prev_size
            USING ERRCODE = 'check_violation', CONSTRAINT = 'registry_checkpoints_advance';
    END IF;
    SELECT entry_hash INTO actual FROM registry_entries WHERE registry_id = NEW.registry_id AND log_seq = NEW.tree_size;
    IF actual IS DISTINCT FROM NEW.head_hash THEN
        RAISE EXCEPTION 'registry % checkpoint % head is not the hash of entry %', NEW.registry_id, NEW.checkpoint_seq, NEW.tree_size
            USING ERRCODE = 'check_violation', CONSTRAINT = 'registry_checkpoints_head_matches_log';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_registry_checkpoints_admissible
    BEFORE INSERT ON registry_checkpoints
    FOR EACH ROW EXECUTE FUNCTION ukyc_registry_checkpoints_admissible();

SELECT ukyc_make_append_only('registry_checkpoints');

-- The registry is public within a deployment: every relying party's verifier
-- reads it, and so does an auditor. It holds no customer data.
GRANT SELECT ON registry_entries, registry_checkpoints TO ukyc_verifier, ukyc_audit_reader;

COMMIT;
