package credential_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// bindHolder gives the block an ACTIVE holder reference, enrolled under a
// GRANTED BIOMETRIC_REUSE_ENROLLMENT consent of the block's session, as an
// onboarding with enrollment leaves it (§30.10). Development onboarding does
// not enroll yet, so both rows are written directly; the reference's
// admissibility trigger, which wants the session still open, is disabled and
// re-enabled inside the one transaction, so no other session ever sees the
// table without it.
func (f *fixture) bindHolder(t *testing.T, block uuid.UUID) (reference, consentID uuid.UUID) {
	t.Helper()
	return f.bindHolderFor(t, block, "1 day")
}

// bindHolderFor is bindHolder with the enrollment consent valid for the given
// interval from now; a negative one has already lapsed.
func (f *fixture) bindHolderFor(t *testing.T, block uuid.UUID, consentFor string) (reference, consentID uuid.UUID) {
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
	reference, consentID = uuid.New(), uuid.New()
	_, err = tx.Exec(ctx, `
		INSERT INTO consents (consent_id, tenant_id, institution_id, session_id, consent_type, consent_text_version, granted_by,
			granted_at, valid_until, state)
		SELECT $1, tenant_id, institution_id, created_from_session_id, 'BIOMETRIC_REUSE_ENROLLMENT', 'enrollment-v1', 'holder',
			now() - interval '2 days', now() + $3::interval, 'GRANTED'
		  FROM identity_blocks WHERE block_id = $2`, consentID, block, consentFor)
	must(t, err)
	_, err = tx.Exec(ctx, `ALTER TABLE holder_biometric_references DISABLE TRIGGER trg_holder_biometric_references_admissible`)
	must(t, err)
	_, err = tx.Exec(ctx, `
		INSERT INTO holder_biometric_references (reference_id, tenant_id, institution_id, block_id, session_id, consent_id, capture_id,
			liveness_evidence_id, match_evidence_id, source, template_ct, template_dek_id, template_format, template_quality_ppm,
			extractor_model_id, extractor_model_version, provider_class, state, enrolled_at, activated_at, expires_at)
		SELECT $1, b.tenant_id, b.institution_id, b.block_id, b.created_from_session_id, $2, $3,
			(SELECT evidence_id FROM evidence WHERE session_id = b.created_from_session_id AND evidence_type = 'LIVENESS' LIMIT 1),
			(SELECT evidence_id FROM evidence WHERE session_id = b.created_from_session_id AND evidence_type = 'IDENTITY_MATCH' LIMIT 1),
			'LIVE_CAPTURE', '\x00', v.claims_dek_id, 'standin-template-v1', 900000, 'standin-face', '1', 'STAND_IN', 'ACTIVE',
			now() - interval '1 minute', now(), now() + interval '30 minutes'
		  FROM identity_blocks b JOIN identity_block_versions v ON v.block_id = b.block_id AND v.version_no = b.current_version_no
		 WHERE b.block_id = $4`, reference, consentID, uuid.New(), block)
	must(t, err)
	_, err = tx.Exec(ctx, `ALTER TABLE holder_biometric_references ENABLE TRIGGER trg_holder_biometric_references_admissible`)
	must(t, err)
	must(t, tx.Commit(ctx))
	return reference, consentID
}

func (f *fixture) referenceState(t *testing.T, reference uuid.UUID) string {
	t.Helper()
	var state string
	must(t, f.s.Pool.QueryRow(context.Background(), `SELECT state FROM holder_biometric_references WHERE reference_id = $1`,
		reference).Scan(&state))
	return state
}

func (f *fixture) revokeEnrollment(t *testing.T, consentID uuid.UUID) {
	t.Helper()
	must(t, f.s.Consents.Revoke(context.Background(), consent.RevokeRequest{TenantID: f.tn.ID, ConsentID: consentID,
		Actor: applier.Actor{Kind: fsm.ActorInstitution, ID: "prin_bank"}, Reason: consent.ReasonHolderRevoked, CommandID: uuid.NewString()}))
}

// §30.10: the holder withdraws enrollment consent. The reference is revoked,
// and in the same unit the credential bound to it is REVOKED
// (HOLDER_REFERENCE_REVOKED) and its list marked for publication; an unbound
// credential of the same bank is untouched.
func TestWithdrawingEnrollmentRevokesTheBoundCredential(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, true)
	person := "withdrawn-" + uuid.NewString()[:8]
	session, block := f.s.Verified(t, f.tn.Tenant, person)
	reference, consentID := f.bindHolder(t, block)
	first := f.request(t, session)
	must(t, f.issuer.Advance(ctx, first))
	superseded := *f.job(t, first).credentialID
	id := f.request(t, f.s.Refreshed(t, f.tn.Tenant, person, block))
	must(t, f.issuer.Advance(ctx, id))
	cred := *f.job(t, id).credentialID
	_, otherBlock, otherJob := f.verified(t)
	otherRef, _ := f.bindHolder(t, otherBlock)
	must(t, f.issuer.Advance(ctx, otherJob))
	untouched := *f.job(t, otherJob).credentialID

	f.revokeEnrollment(t, consentID)
	if s := f.referenceState(t, reference); s != "REVOKED" {
		t.Fatalf("the reference is %s", s)
	}
	c := f.credential(t, cred)
	if c.state != "REVOKED" || c.events[len(c.events)-1] != "REVOKED:"+credential.ReasonHolderReferenceRevoked || !c.dirty {
		t.Fatalf("the bound credential: %+v", c)
	}
	if c := f.credential(t, untouched); c.state != "ACTIVE" || f.referenceState(t, otherRef) != "ACTIVE" {
		t.Fatalf("another holder's credential: %+v", c)
	}
	// A credential already out of use keeps its state: revoking one later is
	// the issuer's finding to make (§30.13).
	if c := f.credential(t, superseded); c.state != "SUPERSEDED" {
		t.Fatalf("the superseded credential: %+v", c)
	}
}

// A lapsed enrollment consent expires the reference, and no more: the bound
// credential's validity already ends by the reference's (§14.4), so it runs
// to it.
func TestALapsedEnrollmentLeavesTheCredentialToItsValidity(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, true)
	_, block, id := f.verified(t)
	reference, consentID := f.bindHolderFor(t, block, "-1 hour")
	must(t, f.issuer.Advance(ctx, id))
	cred := *f.job(t, id).credentialID
	must(t, f.s.Consents.Expire(ctx, f.tn.ID, consentID, uuid.NewString()))
	if s, c := f.referenceState(t, reference), f.credential(t, cred); s != "EXPIRED" || c.state != "ACTIVE" {
		t.Fatalf("after the consent lapsed: reference %s, credential %+v", s, c)
	}
}

// A reference revoked while its job was being signed binds nothing: the job
// fails at completion rather than issue a credential bound to a reference no
// one may match against, and keeps the signature as an orphan.
func TestAReferenceRevokedDuringSigningIsNotBound(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, true)
	_, block, id := f.verified(t)
	_, consentID := f.bindHolder(t, block)
	m := &meddling{inner: f.agents, before: func() { f.revokeEnrollment(t, consentID) }}
	is, err := credential.NewIssuer(f.s.App, f.s.Pool, f.s.Keys, f.s.Blocks, f.s.Policies, m, f.registry,
		credential.Options{Env: "dev", RegistryID: f.s.Registry.RegistryID(), ActorID: "svc_issuance", Name: "meddled-" + uuid.NewString()[:8],
			MaxAttempts: 3, BackoffBase: time.Millisecond, BackoffMax: time.Millisecond})
	must(t, err)
	must(t, is.Advance(ctx, id))
	j := f.job(t, id)
	if j.state != "FAILED" || j.failure != credential.ReasonHolderReferenceRevoked || j.orphan == nil {
		t.Fatalf("job %+v", j)
	}
	f.leftNothing(t, id)
}

// §7.4 and §30.10: a closed relationship's credentials run to their validity,
// so the reference they are bound to is kept while one is live; the block is
// archived only once none is, and archiving ends the reference. A closed
// block with no live bound credential ends its reference at once.
func TestAClosedBlockKeepsTheReferenceItsCredentialsNeed(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, true)
	_, block, id := f.verified(t)
	reference, _ := f.bindHolder(t, block)
	must(t, f.issuer.Advance(ctx, id))
	cred := *f.job(t, id).credentialID

	f.block(t, f.s.Blocks.Close, block, "RELATIONSHIP_ENDED")
	if s, c := f.referenceState(t, reference), f.credential(t, cred); s != "ACTIVE" || c.state != "ACTIVE" {
		t.Fatalf("after closing: reference %s, credential %s", s, c.state)
	}
	if err := f.s.Blocks.Archive(ctx, f.tn.ID, block, uuid.NewString()); err == nil {
		t.Fatal("a block with a live credential was archived")
	}
	if s := f.referenceState(t, reference); s != "ACTIVE" {
		t.Fatalf("a refused archive ended the reference: %s", s)
	}
	must(t, f.statuses(t).Revoke(ctx, request(f, cred, credential.ReasonIssuerRevoked)))
	must(t, f.s.Blocks.Archive(ctx, f.tn.ID, block, uuid.NewString()))
	if s := f.referenceState(t, reference); s != "REVOKED" {
		t.Fatalf("after archiving: reference %s", s)
	}

	_, unbound := f.s.Verified(t, f.tn.Tenant, "unissued-"+uuid.NewString()[:8])
	alone, _ := f.bindHolder(t, unbound)
	f.block(t, f.s.Blocks.Close, unbound, "RELATIONSHIP_ENDED")
	if s := f.referenceState(t, alone); s != "REVOKED" {
		t.Fatalf("a closed block's reference with no credential: %s", s)
	}
}

// A revoked block ends everything at once: its reference is revoked though a
// credential was bound to it, and the credential is REVOKED with the block.
func TestARevokedBlockEndsItsReferenceAndCredentials(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, true)
	_, block, id := f.verified(t)
	reference, _ := f.bindHolder(t, block)
	must(t, f.issuer.Advance(ctx, id))
	cred := *f.job(t, id).credentialID
	f.block(t, f.s.Blocks.Revoke, block, "IDENTITY_FRAUD")
	c := f.credential(t, cred)
	if s := f.referenceState(t, reference); s != "REVOKED" || c.state != "REVOKED" || c.events[len(c.events)-1] != "REVOKED:BLOCK_REVOKED" {
		t.Fatalf("after the block's revocation: reference %s, credential %+v", s, c)
	}
}

// Enrolled at onboarding, the holder's credential is bound to the reference
// enrolled from their capture: the whole path, with nothing written by hand.
func TestAnEnrolledHolderGetsABoundCredential(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, true)
	session, block := f.s.Enrolled(t, f.tn.Tenant, "bound-"+uuid.NewString()[:8])
	id := f.request(t, session)
	must(t, f.issuer.Advance(ctx, id))
	j := f.job(t, id)
	if j.state != "COMPLETED" {
		t.Fatalf("job %+v", j)
	}
	var reference, boundTo uuid.UUID
	must(t, f.s.Pool.QueryRow(ctx, `SELECT reference_id FROM holder_biometric_references WHERE block_id = $1 AND state = 'ACTIVE'`,
		block).Scan(&reference))
	must(t, f.s.Pool.QueryRow(ctx, `SELECT holder_reference_id FROM credentials WHERE credential_id = $1`, *j.credentialID).Scan(&boundTo))
	if boundTo != reference {
		t.Fatalf("the credential is bound to %s, not the enrolled reference %s", boundTo, reference)
	}
}
