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

// BlockDependent cancels a block's issuance jobs that have not reached the
// agent when the block stops being ACTIVE (§30.12). A job already dispatched
// cannot be cancelled — a signature may exist — and fails instead when it
// finds the block not ACTIVE at completion.
func BlockDependent(actorID string) identityblock.Dependent {
	return blockDependent{actor: applier.Actor{Kind: fsm.ActorService, ID: actorID}}
}

type blockDependent struct{ actor applier.Actor }

func (blockDependent) Name() string { return "issuance jobs" }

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

func (d blockDependent) Locks(ctx context.Context, tx pgx.Tx, tenantID, blockID uuid.UUID, trigger fsm.Trigger) ([]applier.LockRef, error) {
	if !cancels(trigger) {
		return nil, nil
	}
	jobs, err := cancellable(ctx, tx, tenantID, blockID)
	if err != nil {
		return nil, err
	}
	refs := make([]applier.LockRef, 0, len(jobs))
	for _, j := range jobs {
		refs = append(refs, jobLock(j))
	}
	return refs, nil
}

func (d blockDependent) Apply(ctx context.Context, u *applier.Unit, c identityblock.Cascade) error {
	if !cancels(c.Trigger) {
		return nil
	}
	jobs, err := cancellable(ctx, u.Tx(), c.TenantID, c.BlockID)
	if err != nil {
		return err
	}
	for _, j := range jobs {
		if err := endJobIn(ctx, u, d.actor, j, TriggerCancel, ReasonBlockCascade, c.CommandID+":issuance:"+j.id.String(), nil); err != nil {
			return err
		}
	}
	return nil
}
