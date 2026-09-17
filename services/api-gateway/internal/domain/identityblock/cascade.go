package identityblock

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Cascade describes a block transition to what depends on the block (§7.4).
type Cascade struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	BlockID       uuid.UUID
	Trigger       fsm.Trigger
	From          State
	To            State
	// SuspensionID identifies a suspension. A suspend cascade carries the new
	// one; a reinstate, close or revoke cascade carries the one being ended, so
	// a dependent reverses exactly what that suspension did and nothing that
	// was suspended for another reason.
	SuspensionID *uuid.UUID
	// MaterialChange is set when an appended version changed who the block
	// says the customer is.
	MaterialChange bool
	Actor          applier.Actor
	// CommandID is the block command's id. A dependent derives its own command
	// ids from it, so a replayed block command replays its cascade too.
	CommandID string
}

// Dependent is something whose lifecycle follows its block's.
//
// Phase 1A has one: the holder biometric reference. Credentials and reliance
// links join in Phase 1B, as dependents rather than as edits to this package.
type Dependent interface {
	// Name identifies the dependent in errors.
	Name() string
	// Locks lists the rows the dependent will transition for a trigger. It runs
	// inside the unit, before any lock is taken, so the block and every
	// dependent row are locked together in the canonical order.
	Locks(ctx context.Context, tx pgx.Tx, tenantID, blockID uuid.UUID, trigger fsm.Trigger) ([]applier.LockRef, error)
	// Apply carries the transition to the dependent, in the same unit.
	Apply(ctx context.Context, u *applier.Unit, c Cascade) error
}
