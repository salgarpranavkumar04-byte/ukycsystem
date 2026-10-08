package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

func pool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		t.Skip("Skipping: set APP_DSN")
	}
	p, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(p.Close)
	if err := p.Ping(context.Background()); err != nil {
		t.Skipf("Skipping: %v", err)
	}
	return p
}

// ids returns n sorted v7 ids, so the cursor's order is the order they were made.
func ids(t *testing.T, n int) []uuid.UUID {
	t.Helper()
	out := make([]uuid.UUID, n)
	for i := range out {
		out[i] = uuid.Must(uuid.NewV7())
	}
	return out
}

// due builds a query over a literal list, so the paging can be tested without
// standing up the domain that produces due items.
func due(items []uuid.UUID, tenant uuid.UUID) string {
	rows := make([]string, len(items))
	for i, id := range items {
		rows[i] = fmt.Sprintf("('%s'::uuid, '%s'::uuid)", tenant, id)
	}
	return `SELECT tenant_id, id FROM (VALUES ` + strings.Join(rows, ",") + `) AS t(tenant_id, id)
		 WHERE ($1::uuid[] IS NULL OR tenant_id = ANY($1)) AND id > $3
		 ORDER BY id LIMIT $2`
}

// One item that always fails must not hold up the items behind it. Sweeps are
// how a session expires, a consent lapses and retention ends; a single record
// stuck under a legal hold or a bad row cannot be allowed to stop them.
func TestASweepCarriesOnPastAnItemThatFails(t *testing.T) {
	p := pool(t)
	tenant := uuid.Must(uuid.NewV7())
	items := ids(t, batch*2+7)
	s := sweeps{pool: p, tenants: []uuid.UUID{tenant}}

	poison := errors.New("this record cannot be moved")
	var seen []uuid.UUID
	moved, err := s.sweep(context.Background(), due(items, tenant), func(it item) error {
		seen = append(seen, it.id)
		if it.id == items[0] || it.id == items[batch] {
			return poison
		}
		return nil
	})
	if !errors.Is(err, poison) {
		t.Fatalf("sweep reported %v, want the failure it met", err)
	}
	if moved != len(items)-2 {
		t.Fatalf("moved %d of %d", moved, len(items))
	}
	if len(seen) != len(items) {
		t.Fatalf("saw %d items, want all %d: the cursor did not move past the failures", len(seen), len(items))
	}
	for i, id := range items {
		if seen[i] != id {
			t.Fatalf("item %d was %s, want %s: the pages are out of order", i, seen[i], id)
		}
	}
}

// Another tenant's due items belong to whatever instance owns that tenant.
func TestASweepStaysInsideItsTenants(t *testing.T) {
	p := pool(t)
	mine, theirs := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	items := ids(t, 3)

	scoped := sweeps{pool: p, tenants: []uuid.UUID{mine}}
	moved, err := scoped.sweep(context.Background(), due(items, theirs), func(item) error { return nil })
	if err != nil || moved != 0 {
		t.Fatalf("a scoped sweep moved %d items of another tenant (%v)", moved, err)
	}

	all := sweeps{pool: p}
	moved, err = all.sweep(context.Background(), due(items, theirs), func(item) error { return nil })
	if err != nil || moved != len(items) {
		t.Fatalf("an unscoped sweep moved %d of %d (%v); a deployment handles every tenant", moved, len(items), err)
	}
}

// A run is bounded: a backlog is worked through over several runs rather than
// holding the job's goroutine.
func TestASweepStopsAfterItsPageLimit(t *testing.T) {
	p := pool(t)
	tenant := uuid.Must(uuid.NewV7())
	items := ids(t, batch*(maxPages+1))
	s := sweeps{pool: p, tenants: []uuid.UUID{tenant}}

	moved, err := s.sweep(context.Background(), due(items, tenant), func(item) error { return nil })
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if moved != batch*maxPages {
		t.Fatalf("moved %d, want one run's limit of %d", moved, batch*maxPages)
	}
}

// A lost race is ordinary and not reported; a person another block holds fails
// the same way every time and must be seen. Treating it as a race is how four
// sessions sat in DECISION_MADE with nothing in the log (system run, 2026-09-18).
func TestADuplicateIsNotALostRace(t *testing.T) {
	duplicate := fmt.Errorf("%w: %w", identityblock.ErrDuplicateBlock, fsm.Conflict("held by another block"))
	if raced(duplicate) {
		t.Fatal("a duplicate block is treated as a lost race, so nothing reports it")
	}
	if !raced(fsm.Conflict("version moved")) {
		t.Fatal("an ordinary version conflict is reported as a failure")
	}
}

// Only a policy that issues on its own is swept for VERIFIED sessions; one
// that issues on request, or not at all, is left to the institution.
func TestOnlyAutoIssuingPoliciesAreSwept(t *testing.T) {
	parse := func(section string) *policy.Policy {
		t.Helper()
		raw, err := os.ReadFile("../domain/policy/testdata/policy-dev.yaml")
		if err != nil {
			t.Fatal(err)
		}
		s := string(raw)
		s = s[:strings.Index(s, "# What a VERIFIED onboarding issues")] + section
		s = strings.Replace(s, "0192f000-0000-7000-8000-00000000a001", uuid.NewString(), 1)
		p, err := policy.Parse([]byte(s), "dev")
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	const section = "issuance:\n  issue_credential: %t\n  portable_claims: [subject_token]\n  max_credential_age_days: 30\n  require_holder_binding: false\n"
	auto, manual, none := parse(fmt.Sprintf(section, true)), parse(fmt.Sprintf(section, false)), parse("")
	got := autoIssuing([]*policy.Policy{auto, manual, none})
	if len(got) != 1 || got[0].InstitutionID != auto.InstitutionID() || got[0].Version != auto.Version() {
		t.Fatalf("swept %+v", got)
	}
}
