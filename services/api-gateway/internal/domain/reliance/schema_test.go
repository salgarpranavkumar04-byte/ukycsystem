package reliance_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/testenv"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// world is an issuer, a relier, and a delivered transfer between them.
type world struct {
	s        *testenv.Stack
	issuer   testenv.IssuingTenant
	relier   testenv.Tenant
	lineage  []byte
	transfer testenv.Transferred
}

func newWorld(t *testing.T) world {
	t.Helper()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	delivered := s.Delivered(t, issuer, relier, "linked-"+uuid.NewString()[:8])
	s.Retrieve(t, relier, delivered.TransferID)
	ref, err := reliance.LineageRef(s.Digests, issuer.InstitutionID, delivered.LineageID)
	must(t, err)
	return world{s: s, issuer: issuer, relier: relier, lineage: ref, transfer: delivered}
}

// insertLink writes a link directly, as only the reuse session's own
// transaction will once batch 3 lands. It is here to exercise the constraints
// the schema places on one.
func (w world) insertLink(t *testing.T, blockID uuid.UUID, ref []byte) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	_, err := w.s.Pool.Exec(context.Background(), `
		INSERT INTO reliance_links (link_id, tenant_id, relier_institution_id, relier_block_id, issuer_institution_id,
			issuer_lineage_ref, link_type, purpose_code, reliance_valid_until, upstream_assurance,
			holder_verification_assurance, state)
		VALUES ($1,$2,$3,$4,$5,$6,'CREDENTIAL_RELIANCE','ACCOUNT_OPENING',now() + interval '180 days','AL2',
			'ISSUER_ENROLLED_FACE_1TO1/STAND_IN/AL2','ACTIVE')`,
		id, w.relier.ID, w.relier.InstitutionID, blockID, w.issuer.InstitutionID, ref)
	must(t, err)
	return id
}

// relierBlock is a block of the relier's own, as a reuse session would leave.
func (w world) relierBlock(t *testing.T) uuid.UUID {
	t.Helper()
	_, blockID := w.s.Verified(t, w.relier, "relier-block-"+uuid.NewString()[:8])
	return blockID
}

// A reuse session as batch 2 will make one, written directly because reuse
// onboarding does not exist yet. It is here so the trigger below can be shown
// what it refuses and what it accepts, which is the whole of invariant I11.
func (w world) reuseSession(t *testing.T, tn testenv.Tenant, transferID uuid.UUID, state string) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	_, err := w.s.Pool.Exec(context.Background(), `
		INSERT INTO verification_sessions (session_id, tenant_id, institution_id, session_type, subtype, state,
			check_plan_version, created_by, expires_at, transfer_session_id)
		VALUES ($1,$2,$3,'ONBOARDING_REUSE','CLAIMS',$4,'plan-v1.0.0','prin_relier',now() + interval '1 day',$5)`,
		id, tn.ID, tn.InstitutionID, state, transferID)
	must(t, err)
	return id
}

// insertBasis is the write the trigger guards: everything but the link, the
// transfer and the reuse session comes from the transfer itself, because those
// three are what a forged provenance would have to lie about.
func (w world) insertBasis(link, transferID, reuseID uuid.UUID) error {
	_, err := w.s.Pool.Exec(context.Background(), `
		INSERT INTO reliance_link_basis (link_id, transfer_session_id, reuse_session_id, decision_id, consent_id,
			authorization_id, authenticity_evidence_id, validity_evidence_id, liveness_evidence_id,
			holder_match_evidence_id, reuse_evidence_id, credential_digest, presentation_receipt_digest,
			disclosed_claims, relier_policy_version)
		SELECT $1, t.transfer_session_id, $2, t.pre_disclosure_decision_id, t.consent_id, t.authorization_id,
		       t.authenticity_evidence_id, t.validity_evidence_id, t.liveness_evidence_id, t.holder_match_evidence_id,
		       t.liveness_evidence_id, $3, $3, ARRAY['subject_token'], 'policy-v1.0.0'
		  FROM credential_transfer_sessions t WHERE t.transfer_session_id = $4`,
		link, reuseID, make([]byte, 32), transferID)
	return err
}

// §8.5 and invariant I11: there is no API that creates a link, and the
// database will not take a basis that was not earned. Each condition the
// trigger states is put to it separately, because a guard that refuses
// everything for one reason is not the guard the design asked for: the basis
// must name a transfer DELIVERED to this very institution, and a VERIFIED
// reuse session of its own.
func TestABasisIsRefusedUnlessItWasEarned(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	link := w.insertLink(t, w.relierBlock(t), w.lineage)

	// Another relier with a delivery of its own, and a transfer of this
	// relier's that it has not collected yet.
	other := w.s.RelyingTenant(t)
	theirs := w.s.Delivered(t, w.issuer, other, "someone-else-"+uuid.NewString()[:8])
	w.s.Retrieve(t, other, theirs.TransferID)
	uncollected := w.s.Delivered(t, w.issuer, w.relier, "uncollected-"+uuid.NewString()[:8])

	ownFull, _ := w.s.Verified(t, w.relier, "full-"+uuid.NewString()[:8])
	// One live reuse session per delivery (migration 000031), so each of these
	// is on a delivery of its own.
	verified := w.reuseSession(t, w.relier, w.transfer.TransferID, "VERIFIED")
	underway := w.reuseSession(t, w.relier, uncollected.TransferID, "REUSE_EVIDENCE_PENDING")
	anothers := w.reuseSession(t, other, theirs.TransferID, "VERIFIED")

	for _, tc := range []struct {
		why      string
		transfer uuid.UUID
		session  uuid.UUID
	}{
		{"no reuse session at all", w.transfer.TransferID, uuid.Must(uuid.NewV7())},
		{"the relier's own full onboarding, which decided nothing about reuse", w.transfer.TransferID, ownFull},
		{"a reuse session still under way", w.transfer.TransferID, underway},
		{"another institution's reuse session", w.transfer.TransferID, anothers},
		{"a transfer delivered to another institution", theirs.TransferID, verified},
		{"a transfer the relier has not collected", uncollected.TransferID, verified},
	} {
		if err := w.insertBasis(link, tc.transfer, tc.session); err == nil {
			t.Errorf("a basis was accepted with %s", tc.why)
		}
	}
	var basis int
	must(t, w.s.Pool.QueryRow(ctx, `SELECT count(*) FROM reliance_link_basis WHERE link_id = $1`, link).Scan(&basis))
	if basis != 0 {
		t.Fatalf("%d unearned basis rows exist", basis)
	}

	// And the one that was earned: a delivered transfer of this institution's,
	// and a VERIFIED reuse session of its own.
	must(t, w.insertBasis(link, w.transfer.TransferID, verified))
	must(t, w.s.Pool.QueryRow(ctx, `SELECT count(*) FROM reliance_link_basis WHERE link_id = $1`, link).Scan(&basis))
	if basis != 1 {
		t.Fatalf("the earned basis left %d rows", basis)
	}
}

// One link per relier block and issuer lineage (§8.5): a second presentation
// appends a basis, and cannot make a second edge.
func TestOneLinkPerBlockAndLineage(t *testing.T) {
	w := newWorld(t)
	block := w.relierBlock(t)
	w.insertLink(t, block, w.lineage)

	_, err := w.s.Pool.Exec(context.Background(), `
		INSERT INTO reliance_links (link_id, tenant_id, relier_institution_id, relier_block_id, issuer_institution_id,
			issuer_lineage_ref, link_type, purpose_code, reliance_valid_until, upstream_assurance,
			holder_verification_assurance, state)
		VALUES ($1,$2,$3,$4,$5,$6,'CREDENTIAL_RELIANCE','ACCOUNT_OPENING',now() + interval '1 day','AL2','x','ACTIVE')`,
		uuid.Must(uuid.NewV7()), w.relier.ID, w.relier.InstitutionID, block, w.issuer.InstitutionID, w.lineage)
	if err == nil {
		t.Fatal("a second link was made for the same block and lineage")
	}
	// Another block of the relier's, for the same lineage, is a different edge.
	w.insertLink(t, w.relierBlock(t), w.lineage)
}

// The lineage reference is what the relier holds instead of the issuer's block
// (§9.2): the same lineage always gives the same bytes, a different lineage or
// a different issuer gives different bytes, and it is not the lineage id.
func TestTheLineageReferenceIsOpaqueAndStable(t *testing.T) {
	w := newWorld(t)
	again, err := reliance.LineageRef(w.s.Digests, w.issuer.InstitutionID, w.transfer.LineageID)
	must(t, err)
	if string(again) != string(w.lineage) {
		t.Fatal("the same lineage gave two references")
	}
	other, err := reliance.LineageRef(w.s.Digests, w.issuer.InstitutionID, uuid.Must(uuid.NewV7()))
	must(t, err)
	elsewhere, err := reliance.LineageRef(w.s.Digests, uuid.Must(uuid.NewV7()), w.transfer.LineageID)
	must(t, err)
	if string(other) == string(w.lineage) || string(elsewhere) == string(w.lineage) {
		t.Fatal("the reference does not separate lineages or issuers")
	}
	if len(w.lineage) != 32 {
		t.Fatalf("the reference is %d bytes", len(w.lineage))
	}
	for _, s := range []string{w.transfer.LineageID.String(), w.transfer.CredentialID.String(),
		w.issuer.InstitutionID.String()} {
		if containsBytes(w.lineage, s) {
			t.Fatalf("the reference carries %s", s)
		}
	}
}

func containsBytes(b []byte, want string) bool {
	return len(want) > 0 && stringsContains(string(b), want)
}

func stringsContains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// A link's provenance and its history are append-only: a relier cannot rewrite
// why it relied on something, nor erase what happened to the link.
func TestALinksProvenanceAndHistoryAreAppendOnly(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	link := w.insertLink(t, w.relierBlock(t), w.lineage)
	_, err := w.s.Pool.Exec(ctx, `
		INSERT INTO reliance_link_events (link_id, seq, from_state, to_state, reason_code, actor_kind, actor_id)
		VALUES ($1, 1, 'ACTIVE', 'SUSPENDED', 'CHALLENGED', 'HOLDER', 'holder:test')`, link)
	must(t, err)

	// And the provenance the relier relied on, which is the part a relier with
	// a bad link would most want to change afterwards.
	must(t, w.insertBasis(link, w.transfer.TransferID, w.reuseSession(t, w.relier, w.transfer.TransferID, "VERIFIED")))

	for _, statement := range []string{
		`UPDATE reliance_link_events SET reason_code = 'INVESTIGATION' WHERE link_id = $1`,
		`DELETE FROM reliance_link_events WHERE link_id = $1`,
		`UPDATE reliance_link_basis SET disclosed_claims = ARRAY['full_name'] WHERE link_id = $1`,
		`UPDATE reliance_link_basis SET relier_policy_version = 'policy-v9.9.9' WHERE link_id = $1`,
		`DELETE FROM reliance_link_basis WHERE link_id = $1`,
	} {
		if _, err := w.s.Pool.Exec(ctx, statement, link); err == nil {
			t.Fatalf("a link's history was changed: %s", statement)
		}
	}
	// And the link itself keeps its own time.
	var updated time.Time
	must(t, w.s.Pool.QueryRow(ctx, `SELECT updated_at FROM reliance_links WHERE link_id = $1`, link).Scan(&updated))
	if updated.IsZero() {
		t.Fatal("the link has no updated_at")
	}
}
