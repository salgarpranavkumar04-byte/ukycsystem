package credential

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// BlockDependent carries an identity block's lifecycle to its issuance jobs
// and credentials (02 §7.4; §30.12, §30.13), inside the block transition's
// unit:
//
//   - suspended, revoked or closed: jobs not yet dispatched are CANCELLED (a
//     dispatched job fails when it next finds the block not ACTIVE);
//   - suspended: ACTIVE credentials are SUSPENDED under the block's
//     suspension, and reinstated with it — only those, not credentials the
//     issuer suspended for its own reasons;
//   - revoked: every credential not already REVOKED is REVOKED;
//   - a new version with a material change: ACTIVE and SUSPENDED credentials
//     are REVOKED, since they commit to claims the block no longer holds;
//   - closed: credentials run to their validity (the design's default);
//   - archived: refused while a credential of the block is still live
//     (§30.9: no active credential remains);
//   - purged: the credentials' disclosure material is crypto-shredded; their
//     signed bytes and receipts stay, for verification history.
func BlockDependent(actorID string) identityblock.Dependent {
	return blockDependent{actor: applier.Actor{Kind: fsm.ActorService, ID: actorID}}
}

type blockDependent struct{ actor applier.Actor }

func (blockDependent) Name() string { return "issuance jobs and credentials" }

func cancels(t fsm.Trigger) bool {
	return t == identityblock.TriggerSuspend || t == identityblock.TriggerRevoke || t == identityblock.TriggerClose
}

func cancellable(ctx context.Context, tx pgx.Tx, tenantID, blockID uuid.UUID) ([]job, error) {
	rows, err := tx.Query(ctx, `
		SELECT issuance_job_id, state FROM issuance_jobs
		 WHERE tenant_id = $1 AND block_id = $2 AND state IN ('REQUESTED', 'PAYLOAD_ASSEMBLED')
		 ORDER BY issuance_job_id`, tenantID, blockID)
	if err != nil {
		return nil, fmt.Errorf("credential: find the block's issuance jobs: %w", err)
	}
	defer rows.Close()
	var out []job
	for rows.Next() {
		j := job{tenant: tenantID, block: blockID}
		var state string
		if err := rows.Scan(&j.id, &state); err != nil {
			return nil, err
		}
		j.state = JobState(state)
		out = append(out, j)
	}
	return out, rows.Err()
}

// affected lists the block's credentials a trigger may move.
func affected(ctx context.Context, tx pgx.Tx, tenantID, blockID uuid.UUID, trigger fsm.Trigger) ([]credentialRow, error) {
	var where string
	switch trigger {
	case identityblock.TriggerSuspend:
		where = `c.state = 'ACTIVE'`
	case identityblock.TriggerReinstate:
		where = `c.state = 'SUSPENDED' AND c.suspension_id IS NOT NULL`
	case identityblock.TriggerRevoke:
		where = `c.state <> 'REVOKED'`
	case identityblock.TriggerAppendVersion:
		where = `c.state IN ('ACTIVE', 'SUSPENDED')`
	default:
		return nil, nil
	}
	rows, err := tx.Query(ctx, `
		SELECT c.credential_id, c.state, c.status_list_id, c.valid_until <= now(), b.state, c.suspension_id
		  FROM credentials c JOIN identity_blocks b ON b.block_id = c.block_id
		 WHERE c.tenant_id = $1 AND c.block_id = $2 AND `+where+`
		 ORDER BY c.credential_id`, tenantID, blockID)
	if err != nil {
		return nil, fmt.Errorf("credential: find the block's credentials: %w", err)
	}
	defer rows.Close()
	var out []credentialRow
	for rows.Next() {
		c := credentialRow{tenant: tenantID}
		var state string
		if err := rows.Scan(&c.id, &state, &c.listID, &c.expired, &c.blockState, &c.suspensionID); err != nil {
			return nil, err
		}
		c.state = State(state)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (d blockDependent) Locks(ctx context.Context, tx pgx.Tx, tenantID, blockID uuid.UUID, trigger fsm.Trigger) ([]applier.LockRef, error) {
	var refs []applier.LockRef
	if cancels(trigger) {
		jobs, err := cancellable(ctx, tx, tenantID, blockID)
		if err != nil {
			return nil, err
		}
		for _, j := range jobs {
			refs = append(refs, jobLock(j))
		}
	}
	creds, err := affected(ctx, tx, tenantID, blockID, trigger)
	if err != nil {
		return nil, err
	}
	for _, c := range creds {
		refs = append(refs, credentialLock(tenantID, c.id))
	}
	return refs, nil
}

func (d blockDependent) Apply(ctx context.Context, u *applier.Unit, c identityblock.Cascade) error {
	if cancels(c.Trigger) {
		jobs, err := cancellable(ctx, u.Tx(), c.TenantID, c.BlockID)
		if err != nil {
			return err
		}
		for _, j := range jobs {
			if err := endJobIn(ctx, u, d.actor, j, TriggerCancel, ReasonBlockCascade, c.CommandID+":issuance:"+j.id.String(), nil); err != nil {
				return err
			}
		}
	}
	if c.Trigger == identityblock.TriggerArchive {
		var live int
		if err := u.Tx().QueryRow(ctx, `
			SELECT count(*) FROM credentials
			 WHERE tenant_id = $1 AND block_id = $2 AND state IN ('ACTIVE', 'SUSPENDED') AND valid_until > now()`,
			c.TenantID, c.BlockID).Scan(&live); err != nil {
			return fmt.Errorf("credential: count the block's live credentials: %w", err)
		}
		if live > 0 {
			return fsm.PreconditionFailed(ReasonLiveCredentials, "block %s still has %d live credential(s)", c.BlockID, live)
		}
		return nil
	}
	if c.Trigger == identityblock.TriggerPurge {
		if _, err := u.Tx().Exec(ctx, `
			UPDATE wrapped_deks SET destroyed_at = now(), wrapped_key = ''::bytea
			 WHERE destroyed_at IS NULL AND dek_id IN (
			       SELECT d.dek_id FROM credential_disclosures d JOIN issuance_jobs j ON j.issuance_job_id = d.issuance_job_id
			        WHERE j.tenant_id = $1 AND j.block_id = $2)`, c.TenantID, c.BlockID); err != nil {
			return fmt.Errorf("credential: shred the block's disclosures: %w", err)
		}
		return nil
	}
	creds, err := affected(ctx, u.Tx(), c.TenantID, c.BlockID, c.Trigger)
	if err != nil {
		return err
	}
	for _, cred := range creds {
		if err := d.apply(ctx, u, c, cred); err != nil {
			return err
		}
	}
	return nil
}

func (d blockDependent) apply(ctx context.Context, u *applier.Unit, c identityblock.Cascade, cred credentialRow) error {
	cmd := c.CommandID + ":credential:" + cred.id.String()
	cleared := map[string]any{"suspension_id": nil}
	switch c.Trigger {
	case identityblock.TriggerSuspend:
		if c.SuspensionID == nil {
			return nil
		}
		return changeIn(ctx, u, cred, TriggerSuspend, string(StateSuspended), ReasonBlockSuspended, d.actor, cmd,
			map[string]any{"suspension_id": *c.SuspensionID})
	case identityblock.TriggerReinstate:
		// Only what this suspension suspended comes back.
		if c.SuspensionID == nil || cred.suspensionID == nil || *cred.suspensionID != *c.SuspensionID {
			return nil
		}
		if cred.expired {
			return changeIn(ctx, u, cred, TriggerExpire, string(StateExpired), ReasonValidityElapsed, d.actor, cmd, cleared)
		}
		return changeIn(ctx, u, cred, TriggerReinstate, "REINSTATED", ReasonBlockReinstated, d.actor, cmd, cleared)
	case identityblock.TriggerRevoke:
		return changeIn(ctx, u, cred, TriggerRevoke, string(StateRevoked), ReasonBlockRevoked, d.actor, cmd, cleared)
	case identityblock.TriggerAppendVersion:
		if !c.MaterialChange {
			return nil
		}
		return changeIn(ctx, u, cred, TriggerRevoke, string(StateRevoked), ReasonMaterialChange, d.actor, cmd, cleared)
	}
	return nil
}
