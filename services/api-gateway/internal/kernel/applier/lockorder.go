package applier

import (
	"cmp"
	"slices"

	"github.com/google/uuid"
)

// Lock ordering.
//
// A deadlock needs two transactions taking the same two locks in opposite
// orders. The only defence that scales is a total order every transaction
// follows, so this file defines one and gives callers the means to obey it
// (docs/phase-1/10-state-machines.md §30.0 rule 4, story P1.1/S10).
//
// The order, outermost first:
//
//  1. Aggregate rows, sorted by (tenant_id, aggregate type, id).
//  2. Audit chain heads, in ascending tenant_id.
//
// Rank 1 before rank 2 is what makes a single-aggregate Apply deadlock-free
// without any explicit sorting: it takes one aggregate row, then one chain
// head, and nothing holding a chain head ever waits for an aggregate row.
//
// Aggregate type ranks alphabetically. Any total order works; what matters is
// that it is the same everywhere, and an alphabetical one cannot drift out of
// sync with a hand-maintained list as aggregates are added.

// Ref names one aggregate row for locking.
type Ref struct {
	TenantID      uuid.UUID
	AggregateType string
	ID            uuid.UUID
}

// Compare orders two refs by the canonical lock order.
func (r Ref) Compare(other Ref) int {
	if c := cmp.Compare(r.TenantID.String(), other.TenantID.String()); c != 0 {
		return c
	}
	if c := cmp.Compare(r.AggregateType, other.AggregateType); c != 0 {
		return c
	}
	return cmp.Compare(r.ID.String(), other.ID.String())
}

// SortRefs puts refs into the canonical lock order, in place.
//
// A transaction touching more than one aggregate calls this before taking any
// lock. Two transactions over an overlapping set then queue behind each other
// on the first shared row rather than each holding what the other needs.
func SortRefs(refs []Ref) {
	slices.SortFunc(refs, Ref.Compare)
}

// TenantsInLockOrder returns the distinct tenants of a set of refs, in the
// order their audit chain heads must be locked.
func TenantsInLockOrder(refs []Ref) []uuid.UUID {
	seen := make(map[uuid.UUID]struct{}, len(refs))
	out := make([]uuid.UUID, 0, len(refs))
	for _, r := range refs {
		if _, dup := seen[r.TenantID]; dup {
			continue
		}
		seen[r.TenantID] = struct{}{}
		out = append(out, r.TenantID)
	}
	slices.SortFunc(out, func(a, b uuid.UUID) int {
		return cmp.Compare(a.String(), b.String())
	})
	return out
}
