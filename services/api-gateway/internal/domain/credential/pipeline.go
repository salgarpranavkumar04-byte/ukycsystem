package credential

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/biometricref"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/signingkey"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Status reason codes on a credential's events.
const (
	ReasonIssued          = "ISSUED"
	ReasonSuccessorIssued = "SUCCESSOR_ISSUED"
)

// dispatch hands the job to the agent: from here it can no longer be
// cancelled, only failed, because a signature may exist.
func (is *Issuer) dispatch(ctx context.Context, j job) error {
	return is.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, jobLock(j)); err != nil {
			return err
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[JobState]{
			Machine: JobMachine, Table: "issuance_jobs", IDColumn: "issuance_job_id", ID: j.id, TenantID: j.tenant,
			Columns: map[string]any{"attempts": 0, "next_attempt_at": applier.Now},
			Command: applier.Command{Trigger: TriggerDispatch, Actor: is.service(), CommandID: "dispatch:" + j.id.String(),
				Payload: map[string]any{"key_id": j.keyID}},
		})
		return err
	})
}

// sign asks the institution's own agent to sign, and keeps the signature only
// if it verifies under the key the registry holds for that key id — not merely
// under whatever key the agent says it used — and that key is still ACTIVE. A
// valid signature by a key no longer ACTIVE is kept as an orphan, so
// reconciliation expects it.
func (is *Issuer) sign(ctx context.Context, j job) error {
	if err := is.blockStillActive(ctx, j); err != nil {
		return err
	}
	signed, err := is.signers.Sign(ctx, j.institution, j.keyID, j.signingObject, j.id.String())
	sig := signed.Bytes
	var refusal *AgentRefusal
	if errors.As(err, &refusal) {
		return fail(ReasonAgentRefused, "agent refused: %s", refusal.Code)
	}
	if err != nil {
		return err
	}
	key, err := trust.LoadKey(ctx, is.db, is.opts.RegistryID, j.keyID)
	if err != nil {
		return err
	}
	pub, err := key.Signing()
	if err != nil {
		return fail(ReasonSignatureInvalid, "%v", err)
	}
	if _, err := signing.Verify(signing.Key{KeyID: key.KeyID, Purpose: key.Purpose, Algorithm: signing.Ed25519, Public: pub},
		signing.CtxCredential, j.signingObject, sig); err != nil {
		return fail(ReasonSignatureInvalid, "the agent's signature does not verify under registry key %s: %v", key.KeyID, err)
	}
	return is.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, jobLock(j)); err != nil {
			return err
		}
		if key.State != signingkey.StateActive {
			return endJobIn(ctx, u, is.service(), j, TriggerFail, ReasonKeyNotActive, "fail:"+string(j.state)+":"+j.id.String(),
				map[string]any{"signature": sig, "agent_counter": signed.AgentCounter})
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[JobState]{
			Machine: JobMachine, Table: "issuance_jobs", IDColumn: "issuance_job_id", ID: j.id, TenantID: j.tenant,
			Columns: map[string]any{"signature": sig, "agent_counter": signed.AgentCounter, "attempts": 0, "next_attempt_at": applier.Now},
			Command: applier.Command{Trigger: TriggerSigned, Actor: is.service(), CommandID: "signed:" + j.id.String(),
				Payload: map[string]any{"key_id": j.keyID}},
		})
		return err
	})
}

// receipt has the trust registry log the signed credential, then completes.
func (is *Issuer) receipt(ctx context.Context, j job) error {
	if err := is.blockStillActive(ctx, j); err != nil {
		return err
	}
	rec, err := is.receipts.LogCredential(ctx, j.signingObject, j.signature)
	if fsm.IsCode(err, fsm.CodePreconditionFailed) {
		return fail(ReasonReceiptRefused, "the registry refused to log the credential: %v", err)
	}
	if err != nil {
		return err
	}
	return is.complete(ctx, j, rec)
}

// blockStillActive stops a job whose block has left ACTIVE before it asks for
// a signature or a receipt it could not use. Completion checks again, under
// the block's lock.
func (is *Issuer) blockStillActive(ctx context.Context, j job) error {
	var state string
	if err := is.db.QueryRow(ctx, `SELECT state FROM identity_blocks WHERE block_id = $1 AND tenant_id = $2`, j.block, j.tenant).Scan(&state); err != nil {
		return fmt.Errorf("credential: read the block: %w", err)
	}
	if state != string(identityblock.StateActive) {
		return fail(ReasonBlockNotActive, "block %s is %s", j.block, state)
	}
	return nil
}

// StoredReceipt is a receipt as a credential row keeps it: the exact bytes the
// trust log signed, so the envelope a relier receives is those bytes.
type StoredReceipt struct {
	SignedBytes string `json:"signed_bytes"`
	Sig         string `json:"sig"`
	KeyID       string `json:"key_id"`
	LogSeq      int64  `json:"log_seq"`
}

// complete inserts the credential, its first status event and — for a
// re-issuance — the predecessor's supersession, in one unit with the job's
// completion. The block is locked with the job, so it cannot be suspended
// between the check that it is ACTIVE and the credential that depends on it.
func (is *Issuer) complete(ctx context.Context, j job, rec trust.Receipt) error {
	receipt := StoredReceipt{SignedBytes: base64.RawURLEncoding.EncodeToString(rec.SignedBytes),
		Sig: base64.RawURLEncoding.EncodeToString(rec.Signature), KeyID: rec.KeyID, LogSeq: rec.Payload.LogSeq}
	// In institution custody the issuer receives the signed credential before
	// uKYC records it, so a credential row never names bytes nobody holds.
	custody, signedBytes := CustodyPlatform, j.signingObject
	var attestation []byte
	if is.custody != nil {
		var err error
		if attestation, err = is.attest(ctx, j); err != nil {
			return err
		}
		if err := is.putCredential(ctx, j, receipt); err != nil {
			return err
		}
		custody, signedBytes = CustodyInstitution, nil
	}
	return is.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		refs := []applier.LockRef{jobLock(j), identityblock.LockRef(j.tenant, j.block)}
		if j.supersedes != uuid.Nil {
			refs = append(refs, credentialLock(j.tenant, j.supersedes))
		}
		if j.holderReference != nil {
			refs = append(refs, biometricref.LockRef(j.tenant, *j.holderReference))
		}
		if err := u.Lock(ctx, refs...); err != nil {
			return err
		}
		tx := u.Tx()
		var blockState string
		if err := tx.QueryRow(ctx, `SELECT state FROM identity_blocks WHERE block_id = $1`, j.block).Scan(&blockState); err != nil {
			return fmt.Errorf("credential: read the block: %w", err)
		}
		if blockState != string(identityblock.StateActive) {
			return fail(ReasonBlockNotActive, "block %s is %s", j.block, blockState)
		}
		// A reference revoked while the job was being signed binds nothing: the
		// credential is not issued bound to it (§30.10).
		if j.holderReference != nil {
			var refState string
			if err := tx.QueryRow(ctx, `SELECT state FROM holder_biometric_references WHERE reference_id = $1`,
				*j.holderReference).Scan(&refState); err != nil {
				return fmt.Errorf("credential: read the holder reference: %w", err)
			}
			if refState != string(biometricref.StateActive) {
				return fail(ReasonHolderReferenceRevoked, "holder reference %s is %s", *j.holderReference, refState)
			}
		}
		var supersedes any
		if j.supersedes != uuid.Nil {
			supersedes = j.supersedes
		}
		_, err := applier.CreateIn(ctx, u, applier.Creation[State]{
			Machine: Machine, Table: "credentials", IDColumn: "credential_id",
			ID: j.credentialID, TenantID: j.tenant, InstitutionID: &j.institution,
			Command: applier.Command{Trigger: TriggerIssue, Actor: is.service(), CommandID: "issue-credential:" + j.id.String(),
				PolicyVersion: j.policyVersion, ReasonCodes: []string{ReasonIssued},
				Payload: map[string]any{"issuance_job_id": j.id.String(), "key_id": j.keyID, "receipt_log_seq": rec.Payload.LogSeq,
					"status_list_id": j.statusListID}},
			Insert: func(ctx context.Context, tx pgx.Tx, state State) error {
				_, err := tx.Exec(ctx, `
					INSERT INTO credentials (credential_id, tenant_id, institution_id, issuance_job_id, lineage_id, supersedes,
						block_id, block_version, session_id, decision_id, policy_version, signed_bytes, signature, receipt,
						credential_digest, key_id, receipt_log_seq, status_list_id, status_index, valid_until, state,
						holder_reference_id, custody_mode, attestation_digest, lineage_seq)
					-- The lineage's next place, read from the predecessor this
					-- credential names: the database refuses any other number
					-- (18 §A.2 rule 3), and nothing here reads a clock.
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,
						coalesce((SELECT lineage_seq + 1 FROM credentials WHERE credential_id = $6), 1))`,
					j.credentialID, j.tenant, j.institution, j.id, j.lineageID, supersedes, j.block, j.blockVersion, j.session,
					j.decision, j.policyVersion, signedBytes, j.signature, receipt, j.digest, j.keyID, rec.Payload.LogSeq,
					j.statusListID, j.statusIndex, j.validUntil, string(state), j.holderReference, custody, attestation)
				if err != nil {
					return fmt.Errorf("credential: insert credential: %w", err)
				}
				return statusEventIn(ctx, tx, j.tenant, j.credentialID, string(StateActive), ReasonIssued, is.service())
			},
		})
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE status_lists SET dirty = true WHERE list_id = $1`, j.statusListID); err != nil {
			return fmt.Errorf("credential: mark the status list changed: %w", err)
		}
		if j.supersedes != uuid.Nil {
			if err := is.supersedeIn(ctx, u, j); err != nil {
				return err
			}
		}
		cols := map[string]any{"receipt": receipt, "receipt_log_seq": rec.Payload.LogSeq}
		if custody == CustodyInstitution {
			// The issuer holds the credential now; the job keeps its claim
			// names and lets the signed bytes and signature go.
			names, err := ClaimNames(j.signingObject)
			if err != nil {
				return err
			}
			cols["signing_object"], cols["signature"], cols["claim_names"], cols["handed_off_at"] = nil, nil, names, applier.Now
		}
		_, err = applier.ApplyIn(ctx, u, applier.Change[JobState]{
			Machine: JobMachine, Table: "issuance_jobs", IDColumn: "issuance_job_id", ID: j.id, TenantID: j.tenant,
			Columns: cols,
			Command: applier.Command{Trigger: TriggerComplete, Actor: is.service(), CommandID: "complete:" + j.id.String(),
				Payload: map[string]any{"credential_id": j.credentialID.String(), "receipt_log_seq": rec.Payload.LogSeq}},
		})
		return err
	})
}

// supersedeIn moves the credential a re-issuance replaces to SUPERSEDED, if it
// is still ACTIVE or SUSPENDED (§30.13).
func (is *Issuer) supersedeIn(ctx context.Context, u *applier.Unit, j job) error {
	var (
		state, list string
	)
	if err := u.Tx().QueryRow(ctx, `SELECT state, status_list_id FROM credentials WHERE credential_id = $1`, j.supersedes).Scan(&state, &list); err != nil {
		return fmt.Errorf("credential: read the superseded credential: %w", err)
	}
	if state != string(StateActive) && state != string(StateSuspended) {
		return nil
	}
	_, err := applier.ApplyIn(ctx, u, applier.Change[State]{
		Machine: Machine, Table: "credentials", IDColumn: "credential_id", ID: j.supersedes, TenantID: j.tenant,
		Command: applier.Command{Trigger: TriggerSupersede, Actor: is.service(), CommandID: "supersede:" + j.id.String(),
			ReasonCodes: []string{ReasonSuccessorIssued}, Payload: map[string]any{"successor_credential_id": j.credentialID.String()}},
		Effects: func(ctx context.Context, tx pgx.Tx, _ applier.Applied[State]) error {
			if err := statusEventIn(ctx, tx, j.tenant, j.supersedes, string(StateSuperseded), ReasonSuccessorIssued, is.service()); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE status_lists SET dirty = true WHERE list_id = $1`, list)
			return err
		},
	})
	return err
}

func credentialLock(tenantID, credentialID uuid.UUID) applier.LockRef {
	return applier.LockRef{Ref: applier.Ref{TenantID: tenantID, AggregateType: Machine.Name(), ID: credentialID},
		Table: "credentials", IDColumn: "credential_id"}
}

// statusEventIn appends a credential's next status event: the source of truth
// the credentials.state column projects (08 §25.2).
func statusEventIn(ctx context.Context, tx pgx.Tx, tenantID, credentialID uuid.UUID, status, reason string, actor applier.Actor) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO credential_status_events (credential_id, seq, tenant_id, status, reason_code, actor_kind, actor_id)
		SELECT $1, coalesce(max(seq), 0) + 1, $2, $3, $4, $5, $6 FROM credential_status_events WHERE credential_id = $1`,
		credentialID, tenantID, status, reason, string(actor.Kind), actor.ID)
	if err != nil {
		return fmt.Errorf("credential: append a status event: %w", err)
	}
	return nil
}
