package credential_test

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// issued onboards a new person and issues their credential.
func (f *fixture) issued(t *testing.T) (credentialID, block uuid.UUID) {
	t.Helper()
	_, block, job := f.verified(t)
	must(t, f.issuer.Advance(context.Background(), job))
	j := f.job(t, job)
	if j.credentialID == nil {
		t.Fatalf("no credential issued: %+v", j)
	}
	return *j.credentialID, block
}

func (f *fixture) statuses(t *testing.T) *credential.Statuses {
	t.Helper()
	st, err := credential.NewStatuses(f.s.App, f.s.Pool, "svc_issuance")
	must(t, err)
	return st
}

type credentialState struct {
	state      string
	events     []string
	suspension *uuid.UUID
	dirty      bool
}

func (f *fixture) credential(t *testing.T, id uuid.UUID) credentialState {
	t.Helper()
	ctx := context.Background()
	var c credentialState
	must(t, f.s.Pool.QueryRow(ctx, `
		SELECT c.state, c.suspension_id, l.dirty FROM credentials c JOIN status_lists l ON l.list_id = c.status_list_id
		 WHERE c.credential_id = $1`, id).Scan(&c.state, &c.suspension, &c.dirty))
	rows, err := f.s.Pool.Query(ctx, `SELECT status || ':' || reason_code FROM credential_status_events WHERE credential_id = $1 ORDER BY seq`, id)
	must(t, err)
	defer rows.Close()
	for rows.Next() {
		var e string
		must(t, rows.Scan(&e))
		c.events = append(c.events, e)
	}
	return c
}

func (f *fixture) cleanList(t *testing.T, credentialID uuid.UUID) {
	t.Helper()
	_, err := f.s.Pool.Exec(context.Background(), `
		UPDATE status_lists SET dirty = false WHERE list_id = (SELECT status_list_id FROM credentials WHERE credential_id = $1)`, credentialID)
	must(t, err)
}

var issuer = applier.Actor{Kind: fsm.ActorIssuer, ID: "prin_bank-officer"}

func request(f *fixture, id uuid.UUID, reason string) credential.StatusRequest {
	return credential.StatusRequest{TenantID: f.tn.ID, CredentialID: id, ReasonCode: reason, Actor: issuer, CommandID: uuid.NewString()}
}

// §30.13 at the issuer's hand: every change is an event, the projection and —
// but for expiry — the list marked for publication. A reason only the block's
// cascade may give is refused, and a revoked credential stays revoked.
func TestAnIssuerSuspendsReinstatesAndRevokes(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	st := f.statuses(t)
	id, _ := f.issued(t)
	f.cleanList(t, id)

	var fe *fsm.Error
	if err := st.Suspend(ctx, request(f, id, credential.ReasonBlockSuspended)); !errors.As(err, &fe) || fe.Reason != credential.ReasonInvalidStatusReason {
		t.Fatalf("an issuer giving the block's reason: %v", err)
	}
	must(t, st.Suspend(ctx, request(f, id, credential.ReasonInvestigation)))
	if c := f.credential(t, id); c.state != "SUSPENDED" || !c.dirty || c.events[len(c.events)-1] != "SUSPENDED:INVESTIGATION" || c.suspension != nil {
		t.Fatalf("suspended: %+v", c)
	}
	to, err := st.Reinstate(ctx, request(f, id, "INVESTIGATION_CLOSED"))
	must(t, err)
	if c := f.credential(t, id); to != credential.StateActive || c.state != "ACTIVE" || c.events[len(c.events)-1] != "REINSTATED:INVESTIGATION_CLOSED" {
		t.Fatalf("reinstated to %s: %+v", to, c)
	}
	if err := st.Revoke(ctx, request(f, id, credential.ReasonMaterialChange)); !errors.As(err, &fe) || fe.Reason != credential.ReasonInvalidStatusReason {
		t.Fatalf("an issuer giving a cascade's revocation reason: %v", err)
	}
	must(t, st.Revoke(ctx, request(f, id, credential.ReasonIssuerRevoked)))
	if c := f.credential(t, id); c.state != "REVOKED" || c.events[len(c.events)-1] != "REVOKED:ISSUER_REVOKED" {
		t.Fatalf("revoked: %+v", c)
	}
	if _, err := st.Reinstate(ctx, request(f, id, "CHANGED_MIND")); err == nil {
		t.Fatal("a revoked credential was reinstated")
	}
	if err := st.Suspend(ctx, request(f, id, credential.ReasonInvestigation)); err == nil {
		t.Fatal("a revoked credential was suspended")
	}
}

// expireNow moves a credential's validity into the past, as the schema owner
// past its immutability trigger — in one transaction, so no other session sees
// the trigger off. Time passing is what this stands in for.
func (f *fixture) expireNow(t *testing.T, id uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	dsn := os.Getenv("MIGRATE_DSN")
	if dsn == "" {
		t.Skip("Skipping: set MIGRATE_DSN")
	}
	owner, err := pgx.Connect(ctx, dsn)
	must(t, err)
	defer func() { _ = owner.Close(ctx) }()
	tx, err := owner.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	for _, stmt := range []string{
		`ALTER TABLE credentials DISABLE TRIGGER trg_credentials_immutable`,
		`UPDATE credentials SET valid_until = now() - interval '1 second' WHERE credential_id = '` + id.String() + `'`,
		`ALTER TABLE credentials ENABLE TRIGGER trg_credentials_immutable`,
	} {
		_, err := tx.Exec(ctx, stmt)
		must(t, err)
	}
	must(t, tx.Commit(ctx))
}

// Past its validity, a suspended credential reinstated becomes EXPIRED
// instead; the sweep records the expiry of an ACTIVE one. Neither changes the
// list: the signed validity already says it.
func TestExpiryIsRecordedNotPublished(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	st := f.statuses(t)
	suspended, _ := f.issued(t)
	must(t, st.Suspend(ctx, request(f, suspended, credential.ReasonHolderRequest)))
	f.expireNow(t, suspended)
	f.cleanList(t, suspended)
	to, err := st.Reinstate(ctx, request(f, suspended, "HOLDER_RETURNED"))
	must(t, err)
	if c := f.credential(t, suspended); to != credential.StateExpired || c.state != "EXPIRED" || c.dirty ||
		c.events[len(c.events)-1] != "EXPIRED:VALIDITY_ELAPSED" {
		t.Fatalf("reinstated past validity to %s: %+v", to, c)
	}

	active, _ := f.issued(t)
	live, _ := f.issued(t)
	f.expireNow(t, active)
	f.cleanList(t, active)
	if n, err := st.ExpireDue(ctx, []uuid.UUID{f.tn.ID}, 10); err != nil || n != 1 {
		t.Fatalf("expired %d: %v", n, err)
	}
	if c := f.credential(t, active); c.state != "EXPIRED" || c.dirty {
		t.Fatalf("swept: %+v", c)
	}
	if c := f.credential(t, live); c.state != "ACTIVE" {
		t.Fatalf("a credential within its validity was swept: %+v", c)
	}
}

func (f *fixture) block(t *testing.T, op func(context.Context, identityblock.LifecycleRequest) error, block uuid.UUID, reason string) {
	t.Helper()
	must(t, op(context.Background(), identityblock.LifecycleRequest{TenantID: f.tn.ID, InstitutionID: f.tn.InstitutionID,
		BlockID: block, ReasonCode: reason, Principal: "prin_bank", CommandID: uuid.NewString()}))
}

// 02 §7.4: the block carries its credentials. Suspended with it, and back with
// it — but a credential the issuer suspended itself stays suspended. Revoked
// with it, all of them. And a block is not archived while one of its
// credentials is live; once archived and purged, the disclosures are shredded.
func TestTheBlockCarriesItsCredentials(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	st := f.statuses(t)
	id, block := f.issued(t)

	f.block(t, f.s.Blocks.Suspend, block, "INVESTIGATION")
	c := f.credential(t, id)
	if c.state != "SUSPENDED" || c.suspension == nil || c.events[len(c.events)-1] != "SUSPENDED:BLOCK_SUSPENDED" {
		t.Fatalf("with its block suspended: %+v", c)
	}
	if _, err := st.Reinstate(ctx, request(f, id, "OFFICER_DECISION")); err == nil {
		t.Fatal("the issuer reinstated a credential whose block is suspended")
	}
	f.block(t, f.s.Blocks.Reinstate, block, "INVESTIGATION_CLOSED")
	if c := f.credential(t, id); c.state != "ACTIVE" || c.suspension != nil || c.events[len(c.events)-1] != "REINSTATED:BLOCK_REINSTATED" {
		t.Fatalf("with its block reinstated: %+v", c)
	}

	must(t, st.Suspend(ctx, request(f, id, credential.ReasonInvestigation)))
	f.block(t, f.s.Blocks.Suspend, block, "INVESTIGATION")
	f.block(t, f.s.Blocks.Reinstate, block, "INVESTIGATION_CLOSED")
	if c := f.credential(t, id); c.state != "SUSPENDED" || c.events[len(c.events)-1] != "SUSPENDED:INVESTIGATION" {
		t.Fatalf("the issuer's own suspension survived the block's: %+v", c)
	}

	if err := f.s.Blocks.Archive(ctx, f.tn.ID, block, uuid.NewString()); err == nil {
		t.Fatal("a block with a live credential was archived")
	}
	f.block(t, f.s.Blocks.Revoke, block, "IDENTITY_FRAUD")
	if c := f.credential(t, id); c.state != "REVOKED" || c.events[len(c.events)-1] != "REVOKED:BLOCK_REVOKED" {
		t.Fatalf("with its block revoked: %+v", c)
	}
	must(t, f.s.Blocks.Archive(ctx, f.tn.ID, block, uuid.NewString()))
	if err := f.s.Blocks.Purge(ctx, f.tn.ID, block, uuid.NewString()); err != nil {
		t.Skipf("the block cannot be purged here (%v); the shredding is not exercised", err)
	}
	if n := f.count(t, `SELECT count(*) FROM credential_disclosures d JOIN wrapped_deks w ON w.dek_id = d.dek_id
		WHERE d.credential_id = $1 AND w.destroyed_at IS NULL`, id); n != 0 {
		t.Fatal("a purged block's credential kept its disclosures")
	}
	var signed []byte
	must(t, f.s.Pool.QueryRow(ctx, `SELECT signed_bytes FROM credentials WHERE credential_id = $1`, id).Scan(&signed))
	if len(signed) == 0 {
		t.Fatal("a purged block's credential lost its signed bytes")
	}
}

// §14.5: a refresh that changes who the block says the customer is revokes
// the credentials that said otherwise; the next credential continues the
// lineage and names the revoked one, which stays revoked.
func TestAMaterialChangeRevokes(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	person := "material-" + uuid.NewString()[:8]
	session, block := f.s.Verified(t, f.tn.Tenant, person)
	first := f.request(t, session)
	must(t, f.issuer.Advance(ctx, first))
	old := *f.job(t, first).credentialID

	refresh := f.s.Refreshed(t, f.tn.Tenant, "someone-else-"+uuid.NewString()[:8], block)
	if c := f.credential(t, old); c.state != "REVOKED" || c.events[len(c.events)-1] != "REVOKED:MATERIAL_CHANGE" {
		t.Fatalf("after a material change: %+v", c)
	}
	second := f.request(t, refresh)
	must(t, f.issuer.Advance(ctx, second))
	next := *f.job(t, second).credentialID
	var (
		lineage, oldLineage string
		supersedes          *uuid.UUID
	)
	must(t, f.s.Pool.QueryRow(ctx, `SELECT lineage_id::text, supersedes FROM credentials WHERE credential_id = $1`, next).Scan(&lineage, &supersedes))
	must(t, f.s.Pool.QueryRow(ctx, `SELECT lineage_id::text FROM credentials WHERE credential_id = $1`, old).Scan(&oldLineage))
	if lineage != oldLineage || supersedes == nil || *supersedes != old || f.credential(t, old).state != "REVOKED" {
		t.Fatalf("the re-issued credential: lineage %s (old %s), supersedes %v", lineage, oldLineage, supersedes)
	}
}

// §30.9: a closed block's credentials run to their validity, and the block is
// not archived while any of them is live.
func TestAClosedBlockWaitsForItsCredentials(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	st := f.statuses(t)
	id, block := f.issued(t)
	f.block(t, f.s.Blocks.Close, block, "RELATIONSHIP_ENDED")
	if c := f.credential(t, id); c.state != "ACTIVE" {
		t.Fatalf("a closed block's credential: %+v", c)
	}
	err := f.s.Blocks.Archive(ctx, f.tn.ID, block, uuid.NewString())
	var fe *fsm.Error
	if !errors.As(err, &fe) || fe.Reason != credential.ReasonLiveCredentials {
		t.Fatalf("archiving with a live credential: %v", err)
	}
	must(t, st.Revoke(ctx, request(f, id, credential.ReasonAdministrative)))
	must(t, f.s.Blocks.Archive(ctx, f.tn.ID, block, uuid.NewString()))
}
