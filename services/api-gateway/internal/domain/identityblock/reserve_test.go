package identityblock_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

func (f *fixture) reserve(block uuid.UUID, claims identityblock.Claims, subject identityblock.LookupSubject) (*identityblock.Conflict, error) {
	return f.blocks.Reserve(context.Background(), identityblock.ReserveRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, BlockID: block, Lookup: subject, Claims: claims,
		CommandID: uuid.NewString(),
	})
}

// The first session to reserve a person holds them until its block is
// discarded; the next session for that person is told who holds them.
func TestTheFirstSessionToReserveAPersonHoldsThem(t *testing.T) {
	f := newFixture(t)
	first, _ := f.provision(t, f.instID)
	second, _ := f.provision(t, f.instID)
	claims, subject := uniqueSubject()

	if c, err := f.reserve(first, claims, subject); err != nil || c != nil {
		t.Fatalf("first reservation: %+v, %v", c, err)
	}
	// Reserving again, as the decision step does after the duplicate check, is
	// a read: no second event.
	if c, err := f.reserve(first, claims, subject); err != nil || c != nil {
		t.Fatalf("repeated reservation: %+v, %v", c, err)
	}
	var events int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_records
		WHERE tenant_id = $1 AND audit_type = 'IDENTITY_BLOCK_SUBJECT_RESERVED' AND target_id = $2`, f.tenantID, first.String()).Scan(&events); err != nil || events != 1 {
		t.Fatalf("%d reservation audit records (%v), want 1", events, err)
	}
	if b := f.load(t, first); b.State != identityblock.StateProvisional || b.LookupIndex == nil {
		t.Fatalf("the reserving block is %+v, want PROVISIONAL holding the index", b)
	}

	c, err := f.reserve(second, claims, subject)
	if err != nil || c == nil || c.Kind != identityblock.DuplicateConcurrent || c.Holder != first {
		t.Fatalf("second reservation: %+v, %v; want a concurrent duplicate held by %s", c, err, first)
	}
	if b := f.load(t, second); b.LookupIndex != nil {
		t.Fatal("the refused block took the index anyway")
	}

	// A discarded session gives the person back.
	if err := f.blocks.Discard(context.Background(), f.tenantID, first, uuid.NewString()); err != nil {
		t.Fatalf("Discard: %v", err)
	}
	if b := f.load(t, first); b.LookupIndex != nil {
		t.Fatal("a discarded block still holds its reservation")
	}
	if c, err := f.reserve(second, claims, subject); err != nil || c != nil {
		t.Fatalf("reservation after the holder was discarded: %+v, %v", c, err)
	}
}

// Of any number of sessions reserving one person at the same moment, exactly
// one holds them. This is the race the system run of 2026-09-18 found: five
// sessions all passed a duplicate check that only looked.
func TestConcurrentReservationsLeaveExactlyOneHolder(t *testing.T) {
	f := newFixture(t)
	claims, subject := uniqueSubject()
	const n = 8
	blocks := make([]uuid.UUID, n)
	for i := range blocks {
		blocks[i], _ = f.provision(t, f.instID)
	}

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		holders   []uuid.UUID
		conflicts []*identityblock.Conflict
		failures  []error
	)
	for _, b := range blocks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := f.reserve(b, claims, subject)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err != nil:
				failures = append(failures, err)
			case c == nil:
				holders = append(holders, b)
			default:
				conflicts = append(conflicts, c)
			}
		}()
	}
	wg.Wait()

	if len(failures) > 0 || len(holders) != 1 || len(conflicts) != n-1 {
		t.Fatalf("%d holders, %d conflicts, errors %v; want exactly one holder", len(holders), len(conflicts), failures)
	}
	for _, c := range conflicts {
		if c.Kind != identityblock.DuplicateConcurrent || c.Holder != holders[0] {
			t.Fatalf("conflict %+v, want a concurrent duplicate held by %s", c, holders[0])
		}
	}
	var indexed int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM identity_blocks WHERE block_id = ANY($1) AND lookup_index IS NOT NULL`,
		blocks).Scan(&indexed); err != nil || indexed != 1 {
		t.Fatalf("%d blocks hold the index (%v), want 1", indexed, err)
	}
}

// A second onboarding of someone the institution already knows is not always
// an accident: the claims say whether it looks like the same identity, a KYC
// change that belongs in a refresh, or a relationship that has ended.
func TestAConflictSaysWhatKindOfDuplicateItIs(t *testing.T) {
	f := newFixture(t)
	holder, _, claims, subject := f.active(t)

	fresh := func() uuid.UUID { b, _ := f.provision(t, f.instID); return b }

	c, err := f.reserve(fresh(), claims, subject)
	if err != nil || c == nil || c.Kind != identityblock.DuplicateExisting || c.Holder != holder {
		t.Fatalf("same claims: %+v, %v; want an existing identity", c, err)
	}

	changed := claims
	changed.Address = "a different address"
	if c, err := f.reserve(fresh(), changed, subject); err != nil || c == nil || c.Kind != identityblock.DuplicateChanged {
		t.Fatalf("changed claims: %+v, %v; want a suspected KYC change", c, err)
	}

	if err := f.blocks.Close(context.Background(), identityblock.LifecycleRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, BlockID: holder, ReasonCode: "CUSTOMER_EXIT", Principal: "prin_admin", CommandID: uuid.NewString(),
	}); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if c, err := f.reserve(fresh(), claims, subject); err != nil || c == nil || c.Kind != identityblock.DuplicatePriorEnded {
		t.Fatalf("closed holder: %+v, %v; want a prior relationship", c, err)
	}
}

// A block is created for one person. Reserving it for another would silently
// release the first.
func TestABlockCannotBeReservedForASecondPerson(t *testing.T) {
	f := newFixture(t)
	block, _ := f.provision(t, f.instID)
	claims, subject := uniqueSubject()
	if c, err := f.reserve(block, claims, subject); err != nil || c != nil {
		t.Fatalf("reservation: %+v, %v", c, err)
	}
	_, other := uniqueSubject()
	if _, err := f.reserve(block, claims, other); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("reserving a second person: %v, want PRECONDITION_FAILED", err)
	}
}

// The release is the database's rule too: a discarded block holding an index
// would keep the person from ever being onboarded again.
func TestADiscardedBlockCannotHoldAReservation(t *testing.T) {
	f := newFixture(t)
	block, _ := f.provision(t, f.instID)
	if err := f.blocks.Discard(context.Background(), f.tenantID, block, uuid.NewString()); err != nil {
		t.Fatalf("Discard: %v", err)
	}
	_, err := f.pool.Exec(context.Background(), `UPDATE identity_blocks SET lookup_index = $2, lookup_index_key_version = 1
		WHERE block_id = $1`, block, make([]byte, 32))
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != "identity_blocks_discarded_has_no_index" {
		t.Fatalf("a discarded block took an index: %v", err)
	}
}
