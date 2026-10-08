package kycchange_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/testenv"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// world is an issuer with a customer and a credential of their own.
type world struct {
	s      *testenv.Stack
	issuer testenv.IssuingTenant
	block  uuid.UUID
	// credential is the first of its lineage.
	credential uuid.UUID
	lineage    uuid.UUID
}

func newWorld(t *testing.T) world {
	t.Helper()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	credential, block := s.Issued(t, issuer, "changed-"+uuid.NewString()[:8])
	w := world{s: s, issuer: issuer, block: block, credential: credential}
	must(t, s.Pool.QueryRow(context.Background(), `SELECT lineage_id FROM credentials WHERE credential_id = $1`,
		credential).Scan(&w.lineage))
	return w
}

// T-KC-02's database half: a lineage is ordered by its own sequence, and the
// database refuses a successor that skips a place, reuses one, or wanders into
// another lineage. Ordering never rests on a timestamp (§A.2 rule 3).
func TestALineagesOrderIsEnforcedByTheDatabase(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)

	var seq int
	must(t, w.s.Pool.QueryRow(ctx, `SELECT lineage_seq FROM credentials WHERE credential_id = $1`,
		w.credential).Scan(&seq))
	if seq != 1 {
		t.Fatalf("the first credential of a lineage is at %d", seq)
	}

	// A successor as the issuance pipeline writes one: its job first, in the
	// state the credential's own guard requires, then the credential that
	// matches it. Only the lineage's sequence is varied from case to case.
	version := 1
	insert := func(supersedes *uuid.UUID, lineage uuid.UUID, seq int) error {
		job, credential := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
		digest, index := randomDigest(), randomIndex()
		version++
		if _, err := w.s.Pool.Exec(ctx, `
			INSERT INTO issuance_jobs (issuance_job_id, tenant_id, institution_id, block_id, block_version, session_id,
				decision_id, policy_version, state, credential_id, lineage_id, supersedes, key_id, signing_object,
				credential_digest, status_list_id, status_index, valid_until, signature, receipt, receipt_log_seq,
				holder_reference_id)
			SELECT $1, c.tenant_id, c.institution_id, c.block_id, $8, c.session_id, c.decision_id,
			       c.policy_version, 'RECEIPT_PENDING', $2, $3, $4, c.key_id, c.signed_bytes, $5, c.status_list_id,
			       $6, c.valid_until, c.signature, c.receipt, c.receipt_log_seq, c.holder_reference_id
			  FROM credentials c WHERE c.credential_id = $7`,
			job, credential, lineage, supersedes, digest, index, w.credential, version); err != nil {
			return err
		}
		_, err := w.s.Pool.Exec(ctx, `
			INSERT INTO credentials (credential_id, tenant_id, institution_id, issuance_job_id, lineage_id, supersedes,
				block_id, block_version, session_id, decision_id, policy_version, signed_bytes, signature, receipt,
				credential_digest, key_id, receipt_log_seq, status_list_id, status_index, valid_until, state,
				lineage_seq, holder_reference_id)
			SELECT $1, c.tenant_id, c.institution_id, $2, $3, $4, c.block_id, $9, c.session_id,
			       c.decision_id, c.policy_version, c.signed_bytes, c.signature, c.receipt, $5, c.key_id,
			       c.receipt_log_seq, c.status_list_id, $6, c.valid_until, 'ACTIVE', $7, c.holder_reference_id
			  FROM credentials c WHERE c.credential_id = $8`,
			credential, job, lineage, supersedes, digest, index, seq, w.credential, version)
		return err
	}
	// A successor that skips a place, and one that reuses the first's.
	if err := insert(&w.credential, w.lineage, 3); err == nil {
		t.Error("a successor three places along was accepted")
	}
	if err := insert(&w.credential, w.lineage, 1); err == nil {
		t.Error("a successor reused its predecessor's place")
	}
	// A successor that claims to be first.
	if err := insert(nil, w.lineage, 2); err == nil {
		t.Error("a credential that supersedes nothing sat second")
	}
	// A successor of another lineage.
	if err := insert(&w.credential, uuid.Must(uuid.NewV7()), 2); err == nil {
		t.Error("a successor left its predecessor's lineage")
	}
	// The issuance job is what actually writes a successor; this is the shape
	// the database will accept when it does.
	if err := insert(&w.credential, w.lineage, 2); err != nil {
		t.Fatalf("a proper successor was refused: %v", err)
	}
	// Two re-issuances racing on one predecessor each read a sequence of 1 and
	// each write 2. The trigger sees nothing wrong with either; the lineage's
	// own uniqueness is what refuses the second.
	if err := insert(&w.credential, w.lineage, 2); err == nil {
		t.Error("one predecessor was superseded twice at the same place")
	}
}

// T-KC-16's database half: one open change per block. Two changes to one
// customer at once would race to append a version, and the second would be
// deciding on what the first had not yet recorded (§C.1).
func TestABlockHasOneOpenChange(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)

	open := func(seq int, state string) error {
		_, err := w.s.Pool.Exec(ctx, `
			INSERT INTO kyc_changes (change_id, tenant_id, institution_id, block_id, change_seq, source, change_type,
				requested_claims, state, created_by)
			VALUES ($1,$2,$3,$4,$5,'CUSTOMER_REQUEST','ADDRESS_CHANGE',ARRAY['address'],$6,'prin_bank')`,
			uuid.Must(uuid.NewV7()), w.issuer.ID, w.issuer.InstitutionID, w.block, seq, state)
		return err
	}
	must(t, open(1, "CHANGE_DETECTED"))
	if err := open(2, "CHANGE_DETECTED"); err == nil {
		t.Fatal("a second change was opened on a block that already had one")
	}
	// A change that ended is not in the way of the next one, and each of §D's
	// four ends is an end: a change that stops at NO_REISSUANCE_REQUIRED frees
	// the block exactly as a rejected one does.
	seq := 1
	for _, end := range []string{"CHANGE_REJECTED", "REVERIFICATION_FAILED", "NO_REISSUANCE_REQUIRED",
		"NEW_CREDENTIAL_ISSUED"} {
		_, err := w.s.Pool.Exec(ctx, `
			UPDATE kyc_changes SET state = $2, version = version + 1 WHERE block_id = $1 AND change_seq = $3`,
			w.block, end, seq)
		must(t, err)
		seq++
		if err := open(seq, "CHANGE_DETECTED"); err != nil {
			t.Fatalf("a change after a %s one was refused: %v", end, err)
		}
	}
	// And the sequence orders them once each, for good: with nothing open at
	// all, a number that has been used is still used, or the block's history
	// would have two second changes and no way to tell which came first.
	_, err := w.s.Pool.Exec(ctx, `
		UPDATE kyc_changes SET state = 'CHANGE_REJECTED', version = version + 1
		 WHERE block_id = $1 AND change_seq = $2`, w.block, seq)
	must(t, err)
	if err := open(seq-1, "CHANGE_DETECTED"); err == nil {
		t.Error("a change reused an earlier change's place in the block's order")
	}
}

// A dependent the propagation refused must say why, and what it considered is
// never rewritten: the table answers "who was not told, and why".
func TestWhatWasConsideredIsKept(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	relier := w.s.RelyingTenant(t)
	told := w.s.Linked(t, w.issuer, relier, "relied-"+uuid.NewString()[:8])
	passed := w.s.Linked(t, w.issuer, relier, "passed-"+uuid.NewString()[:8])

	var platform uuid.UUID
	must(t, w.s.Pool.QueryRow(ctx, `SELECT tenant_id FROM tenants WHERE kind = 'PLATFORM' LIMIT 1`).Scan(&platform))
	var eventID uuid.UUID
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT event_id FROM domain_events WHERE aggregate_id = $1 ORDER BY occurred_at LIMIT 1`,
		told.CredentialID).Scan(&eventID))

	propagation := uuid.Must(uuid.NewV7())
	start := func(id uuid.UUID, seq int) error {
		_, err := w.s.Pool.Exec(ctx, `
			INSERT INTO change_propagations (propagation_id, tenant_id, source_event_id, class, issuer_institution_id,
				lineage_id, propagation_seq, state)
			VALUES ($1,$2,$3,'REISSUED',$4,$5,$6,'IMPACT_ANALYSIS')`,
			id, platform, eventID, w.issuer.InstitutionID, told.LineageID, seq)
		return err
	}
	must(t, start(propagation, 1))
	// A second propagation for the same source event is the same news.
	if err := start(uuid.Must(uuid.NewV7()), 2); err == nil {
		t.Error("one event started two propagations")
	}

	considered := func(link uuid.UUID, eligible bool, reason *string) error {
		_, err := w.s.Pool.Exec(ctx, `
			INSERT INTO propagation_dependents (propagation_id, link_id, relier_tenant_id, eligible, reason_code)
			VALUES ($1,$2,$3,$4,$5)`, propagation, link, relier.ID, eligible, reason)
		return err
	}
	// A dependent left out without a reason is the record an auditor cannot
	// use, so the database refuses it.
	if err := considered(passed.LinkID, false, nil); err == nil {
		t.Error("a dependent was passed over for no stated reason")
	}
	reason := "RELIANCE_ENDED"
	must(t, considered(passed.LinkID, false, &reason))
	// One that was told needs no reason: it was told.
	must(t, considered(told.LinkID, true, nil))

	// And neither row is revisited afterwards.
	if _, err := w.s.Pool.Exec(ctx, `
		UPDATE propagation_dependents SET eligible = true, reason_code = NULL
		 WHERE propagation_id = $1 AND link_id = $2`, propagation, passed.LinkID); err == nil {
		t.Error("what the propagation considered was rewritten")
	}
	if _, err := w.s.Pool.Exec(ctx, `
		DELETE FROM propagation_dependents WHERE propagation_id = $1`, propagation); err == nil {
		t.Error("what the propagation considered was deleted")
	}

	// One notification per dependent per propagation, and an acknowledgement is
	// whole or absent: an outcome with nobody and no time behind it is not an
	// answer (§F.2).
	notify := func(id, link uuid.UUID, outcome, by *string, at *time.Time) error {
		_, err := w.s.Pool.Exec(ctx, `
			INSERT INTO change_notifications (notification_id, tenant_id, propagation_id, link_id, relier_tenant_id,
				relier_institution_id, class, predecessor_status, state, outcome, acknowledged_by, acknowledged_at)
			VALUES ($1,$2,$3,$4,$5,$6,'REISSUED','SUPERSEDED','PENDING',$7,$8,$9)`,
			id, relier.ID, propagation, link, relier.ID, relier.InstitutionID, outcome, by, at)
		return err
	}
	must(t, notify(uuid.Must(uuid.NewV7()), told.LinkID, nil, nil, nil))
	if err := notify(uuid.Must(uuid.NewV7()), told.LinkID, nil, nil, nil); err == nil {
		t.Error("one dependent was told the same news twice")
	}
	applied, by, now := "APPLIED", "prin_relier", time.Now()
	if err := notify(uuid.Must(uuid.NewV7()), passed.LinkID, &applied, nil, &now); err == nil {
		t.Error("an outcome was recorded with nobody behind it")
	}
	if err := notify(uuid.Must(uuid.NewV7()), passed.LinkID, nil, &by, &now); err == nil {
		t.Error("an acknowledgement was recorded with no outcome")
	}
	must(t, notify(uuid.Must(uuid.NewV7()), passed.LinkID, &applied, &by, &now))
}

func randomDigest() []byte {
	b := make([]byte, 32)
	id := uuid.Must(uuid.NewV7())
	copy(b, id[:])
	copy(b[16:], id[:])
	return b
}

func randomIndex() int {
	id := uuid.Must(uuid.NewV7())
	return int(id[8])<<16 | int(id[9])<<8 | int(id[10])
}
