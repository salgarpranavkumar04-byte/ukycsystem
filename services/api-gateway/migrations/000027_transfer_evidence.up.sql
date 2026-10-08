-- Evidence a transfer records (Phase 1B, Sprint 1.6 batch 4).
--
-- Design references:
--   docs/phase-1/04-credential-and-presentation.md §15.4 (assertions A, B, C1, C2)
--   docs/phase-1/10-state-machines.md §30.6 (evidence), §30.14

BEGIN;

-- Evidence belongs to a verification session or to a credential transfer,
-- never both. A transfer's evidence is in the presentation context.
ALTER TABLE evidence
    ALTER COLUMN session_id DROP NOT NULL,
    ADD COLUMN transfer_session_id uuid REFERENCES credential_transfer_sessions (transfer_session_id);

ALTER TABLE evidence ADD CONSTRAINT evidence_one_owner CHECK (
    (session_id IS NULL) <> (transfer_session_id IS NULL)
    AND (transfer_session_id IS NULL OR (context = 'CREDENTIAL_PRESENTATION' AND check_id IS NULL))
    AND (transfer_session_id IS NOT NULL OR context <> 'CREDENTIAL_PRESENTATION')
);

CREATE INDEX evidence_transfer ON evidence (transfer_session_id, evidence_type, recorded_at) WHERE transfer_session_id IS NOT NULL;

ALTER TABLE credential_transfer_sessions
    ADD CONSTRAINT credential_transfer_sessions_authenticity_fk FOREIGN KEY (authenticity_evidence_id) REFERENCES evidence (evidence_id),
    ADD CONSTRAINT credential_transfer_sessions_validity_fk FOREIGN KEY (validity_evidence_id) REFERENCES evidence (evidence_id);

COMMIT;
