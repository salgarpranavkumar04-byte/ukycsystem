package testenv

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/domain/transfer"
)

// Transferred is one credential presented by its holder to a relier, and
// everything that came of it: what the relier may now build on.
type Transferred struct {
	TransferID   uuid.UUID
	CredentialID uuid.UUID
	LineageID    uuid.UUID
	BlockID      uuid.UUID
	// Holder is the session the person went through it with.
	Holder transfer.Session
}

// Delivered carries a whole transfer, as the drills and the API do: the relier
// asks, the holder engages with the request code and chooses the credential
// with the issuer's share code, the platform validates it, the holder confirms
// the platform's consent and answers one capture challenge, and the platform
// decides, authorizes and makes the delivery available.
//
// It is here because everything built on a transfer — reuse onboarding, links,
// notices — needs one, and a test that reproduced these fifteen steps would be
// testing the transfer rather than its own subject.
func (s *Stack) Delivered(t testing.TB, issuer IssuingTenant, relier Tenant, person string,
	ask ...func(*transfer.RequestInput)) Transferred {
	t.Helper()
	credentialID, blockID := s.IssuedBound(t, issuer, person)
	return s.Presented(t, issuer, relier, credentialID, blockID, person, ask...)
}

// Presented is Delivered for a credential the holder already has: the same
// person presenting the same credential again, to the same relier or another.
// What builds on a second presentation — a link's later basis, a renewal —
// needs one.
func (s *Stack) Presented(t testing.TB, issuer IssuingTenant, relier Tenant, credentialID, blockID uuid.UUID,
	person string, ask ...func(*transfer.RequestInput)) Transferred {
	t.Helper()
	presented := s.Requested(t, issuer, relier, credentialID, blockID, person, ask...)
	return s.consentAndCapture(t, presented, person)
}

// Requested carries a presentation as far as validation: the relier has asked,
// the holder has engaged and chosen the credential, and the platform has
// validated it — so the consent is drafted and waiting to be answered. A test
// that is about the answer itself starts here.
func (s *Stack) Requested(t testing.TB, issuer IssuingTenant, relier Tenant, credentialID, blockID uuid.UUID,
	person string, ask ...func(*transfer.RequestInput)) Transferred {
	t.Helper()
	ctx := context.Background()

	in := transfer.RequestInput{TenantID: relier.ID, InstitutionID: relier.InstitutionID, Purpose: "ACCOUNT_OPENING",
		Claims: []string{"subject_token"}, MinAssurance: "AL1", RPNonce: randomNonce(), Principal: "prin_relier",
		CommandID: uuid.NewString()}
	for _, fn := range ask {
		fn(&in)
	}
	requested, err := s.Transfers.Request(ctx, in)
	must(t, err)

	session, err := s.Transfers.Engage(ctx, transfer.EngageInput{Code: requested.RequestCode.QR, CommandID: uuid.NewString()})
	must(t, err)
	share, err := s.Transfers.IssueShareCode(ctx, transfer.ShareCodeInput{TenantID: issuer.ID,
		InstitutionID: issuer.InstitutionID, CredentialID: credentialID, Principal: "prin_issuer", CommandID: uuid.NewString()})
	must(t, err)
	must(t, s.Transfers.Select(ctx, transfer.SelectInput{Holder: session.Holder, Code: share.Code.QR,
		CommandID: uuid.NewString()}))

	// The issuer's list published and the registry checkpointed, so the
	// platform's own verifier has everything it needs.
	_, err = s.Publisher.PublishDue(ctx, []uuid.UUID{issuer.ID}, 10)
	must(t, err)
	_, _, err = s.Registry.IssueCheckpoint(ctx)
	must(t, err)
	must(t, s.Validator.Validate(ctx, requested.TransferID))

	var lineageID uuid.UUID
	must(t, s.Pool.QueryRow(ctx, `SELECT credential_lineage_id FROM credential_transfer_sessions
		 WHERE transfer_session_id = $1`, requested.TransferID).Scan(&lineageID))
	return Transferred{TransferID: requested.TransferID, CredentialID: credentialID, LineageID: lineageID,
		BlockID: blockID, Holder: s.holderSession(t, session)}
}

// Attempt is the holder's part of a presentation, run to whatever end it
// reaches rather than to a delivery: for tests of a presentation that does not
// complete. It returns the first error the holder's own steps met.
func (s *Stack) Attempt(t testing.TB, presented Transferred, person string) error {
	t.Helper()
	ctx := context.Background()
	holder := s.holderNow(t, presented.Holder)
	view, err := s.Transfers.Consent(ctx, holder)
	if err != nil {
		return err
	}
	if err := s.Transfers.CaptureConsent(ctx, transfer.ConsentDecision{Holder: holder, Digest: view.Digest,
		CommandID: uuid.NewString()}); err != nil {
		return err
	}
	challenge, err := s.Transfers.IssueChallenge(ctx, s.holderNow(t, presented.Holder), uuid.NewString())
	if err != nil {
		return err
	}
	ref := person + ":capture:" + uuid.NewString()
	sum := sha256.Sum256([]byte(ref))
	return s.Transfers.SubmitCapture(ctx, transfer.CaptureInput{Holder: s.holderNow(t, presented.Holder),
		ChallengeID: challenge.ChallengeID, ServerNonce: challenge.ServerNonce, VisualCode: challenge.VisualCode,
		Ref: ref, Digest: sum[:], DurationMS: 5000, CommandID: uuid.NewString()})
}

// consentAndCapture is the holder's part: the consent page, their answer, and
// the one capture that verifies them.
func (s *Stack) consentAndCapture(t testing.TB, presented Transferred, person string) Transferred {
	t.Helper()
	ctx := context.Background()
	session := presented.Holder
	holder := s.holderNow(t, session)
	view, err := s.Transfers.Consent(ctx, holder)
	must(t, err)
	decision := transfer.ConsentDecision{Holder: holder, Digest: view.Digest, CommandID: uuid.NewString()}
	if s.standingConsent && view.Standing != nil {
		// The holder also allowing updates, which is what makes a successor
		// deliverable without asking them again (18 §G.3).
		decision.AllowUpdates, decision.StandingDigest = true, view.Standing.Digest
	}
	must(t, s.Transfers.CaptureConsent(ctx, decision))
	challenge, err := s.Transfers.IssueChallenge(ctx, s.holderNow(t, session), uuid.NewString())
	must(t, err)
	ref := person + ":capture:" + uuid.NewString()
	sum := sha256.Sum256([]byte(ref))
	must(t, s.Transfers.SubmitCapture(ctx, transfer.CaptureInput{Holder: s.holderNow(t, session),
		ChallengeID: challenge.ChallengeID, ServerNonce: challenge.ServerNonce, VisualCode: challenge.VisualCode,
		Ref: ref, Digest: sum[:], DurationMS: 5000, CommandID: uuid.NewString()}))

	s.Deliver(t, presented.TransferID)
	presented.Holder = s.holderSession(t, session)
	return presented
}

// Retrieve is the relier collecting what it was authorized to receive, so a
// transfer reaches DELIVERED.
func (s *Stack) Retrieve(t testing.TB, relier Tenant, transferID uuid.UUID) transfer.Delivery {
	t.Helper()
	d, err := s.Deliveries.Retrieve(context.Background(), transfer.RetrieveInput{TenantID: relier.ID,
		InstitutionID: relier.InstitutionID, TransferID: transferID, Principal: "prin_relier", CommandID: uuid.NewString()})
	must(t, err)
	return d
}

// holderNow re-reads a holder session, so its scope is the database's rather
// than the one the caller remembers.
func (s *Stack) holderNow(t testing.TB, session transfer.Session) transfer.Holder {
	t.Helper()
	h, err := s.Transfers.Authenticate(context.Background(), session.Token)
	must(t, err)
	return h
}

// holderSession is the session as it now stands, token included.
func (s *Stack) holderSession(t testing.TB, session transfer.Session) transfer.Session {
	t.Helper()
	session.Holder = s.holderNow(t, session)
	return session
}

// randomNonce is a relier's 128-bit nonce, which it may not reuse.
func randomNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("testenv: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// AllowingUpdates makes the holders in this stack grant the standing
// permission as well as the disclosure, so what is built on a presentation can
// be updated without a new one.
func (s *Stack) AllowingUpdates() *Stack {
	s.standingConsent = true
	return s
}

// Relied is a relier that has onboarded a customer on a delivered credential:
// a block of its own, and one reliance link on the issuer's lineage.
type Relied struct {
	Transferred
	// SessionID is the relier's ONBOARDING_REUSE session.
	SessionID uuid.UUID
	// RelierBlockID is the block that session provisioned, and LinkID the link
	// its verification created.
	RelierBlockID uuid.UUID
	LinkID        uuid.UUID
}

// Linked delivers a credential to a relier and onboards on it, which is what
// puts a row in the reliance graph. Everything that asks who relied on a
// lineage — change propagation, notices, the relier's inbox — needs one.
func (s *Stack) Linked(t testing.TB, issuer IssuingTenant, relier Tenant, person string) Relied {
	t.Helper()
	ctx := context.Background()
	delivered := s.Delivered(t, issuer, relier, person)
	s.Retrieve(t, relier, delivered.TransferID)
	created, err := s.Orchestrator.CreateReuseSession(ctx, onboarding.ReuseRequest{TenantID: relier.ID,
		InstitutionID: relier.InstitutionID, TransferID: delivered.TransferID, Subtype: onboarding.SubtypeClaims,
		Principal: "prin_relier", CommandID: uuid.NewString()})
	must(t, err)
	s.Drive(t, relier, created.SessionID)
	r := Relied{Transferred: delivered, SessionID: created.SessionID, RelierBlockID: created.BlockID}
	must(t, s.Pool.QueryRow(ctx, `SELECT link_id FROM reliance_links WHERE relier_block_id = $1`,
		created.BlockID).Scan(&r.LinkID))
	return r
}
