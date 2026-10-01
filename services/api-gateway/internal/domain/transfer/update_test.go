package transfer_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/testenv"
)

// Lineage continuity, checked by the platform and again by the relier (18
// §G.3). A credential that does not continue what this relier relied on is not
// delivered to it, whatever the holder permitted: the permission was to be
// updated about *that* credential.
func TestAnUpdateMustContinueTheLineageItRelied0n(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t).AllowingUpdates()
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	relied := s.Linked(t, issuer, relier, "continuous-"+uuid.NewString()[:8])

	// Another customer of the same institution, whose credential is the first
	// of its own lineage.
	other, otherBlock := s.Issued(t, issuer, "another-"+uuid.NewString()[:8])

	// And a real successor — of somebody else's lineage. The other customer is
	// re-verified and re-issued, so this is a credential that supersedes
	// something and sits second in its lineage: everything a successor is,
	// except this relier's.
	otherSuccessor := successorOf(t, s, issuer, otherBlock)

	for _, tc := range []struct {
		name        string
		successor   uuid.UUID
		predecessor uuid.UUID
		reason      string
	}{
		{"a credential that supersedes nothing", other, relied.CredentialID, transfer.ReasonNotTheSuccessor},
		{"the credential the relier already holds", relied.CredentialID, relied.CredentialID,
			transfer.ReasonNotTheSuccessor},
		{"another customer's successor", otherSuccessor, relied.CredentialID, transfer.ReasonNotTheSuccessor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.Deliveries.DeliverUpdate(ctx, transfer.UpdateInput{
				TenantID: relier.ID, InstitutionID: relier.InstitutionID, TransferID: relied.TransferID,
				NotificationID: uuid.Must(uuid.NewV7()), LinkID: relied.LinkID,
				Successor: tc.successor, Predecessor: tc.predecessor,
				Principal: "prin_relier", CommandID: uuid.NewString(),
			})
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("the delivery answered %v, want %s", err, tc.reason)
			}
		})
	}
}

// An update for another institution's presentation does not exist, as every
// tenant-owned record does not exist for anyone else.
func TestAnUpdateIsForTheInstitutionThatRelied(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t).AllowingUpdates()
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	relied := s.Linked(t, issuer, relier, "theirs-"+uuid.NewString()[:8])
	intruder := s.RelyingTenant(t)

	_, err := s.Deliveries.DeliverUpdate(ctx, transfer.UpdateInput{
		TenantID: intruder.ID, InstitutionID: intruder.InstitutionID, TransferID: relied.TransferID,
		NotificationID: uuid.Must(uuid.NewV7()), LinkID: relied.LinkID, Successor: relied.CredentialID,
		Principal: "prin_intruder", CommandID: uuid.NewString(),
	})
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("another institution's presentation answered %v", err)
	}
}

// successorOf re-verifies a customer and returns the successor credential that
// re-issuance produced: a credential that supersedes something and sits second
// in its lineage.
func successorOf(t *testing.T, s *testenv.Stack, issuer testenv.IssuingTenant, block uuid.UUID) uuid.UUID {
	t.Helper()
	s.Change(t, issuer, block, "CONTACT_CHANGE", "subject_token",
		testenv.AsPerson("renamed-"+uuid.NewString()[:8]))
	s.Sign(t, issuer.ID)
	s.Follow(t, issuer.ID)
	var id uuid.UUID
	if err := s.Pool.QueryRow(context.Background(), `
		SELECT credential_id FROM credentials WHERE block_id = $1 AND supersedes IS NOT NULL
		 ORDER BY lineage_seq DESC LIMIT 1`, block).Scan(&id); err != nil {
		t.Fatalf("the other customer has no successor: %v", err)
	}
	return id
}

// The standing permission is bound to the page the holder read, as the
// disclosure is: a confirmation that does not present that page's digest is
// refused, so a relier cannot show one thing and have another recorded.
func TestTheStandingPermissionIsBoundToWhatWasShown(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	person := "bound-" + uuid.NewString()[:8]
	credentialID, blockID := s.IssuedBound(t, issuer, person)
	presented := s.Requested(t, issuer, relier, credentialID, blockID, person)

	view, err := s.Transfers.Consent(ctx, presented.Holder.Holder)
	if err != nil {
		t.Fatalf("Consent: %v", err)
	}
	if view.Standing == nil {
		t.Fatal("the holder was not offered a standing permission")
	}
	// The disclosure's own digest in the standing field: a page the holder was
	// not shown.
	err = s.Transfers.CaptureConsent(ctx, transfer.ConsentDecision{Holder: presented.Holder.Holder,
		Digest: view.Digest, AllowUpdates: true, StandingDigest: view.Digest, CommandID: uuid.NewString()})
	if err == nil || !strings.Contains(err.Error(), "CONSENT_TEXT_MISMATCH") {
		t.Fatalf("a standing permission with the wrong digest answered %v", err)
	}
	// And the real one is accepted.
	must(t, s.Transfers.CaptureConsent(ctx, transfer.ConsentDecision{Holder: presented.Holder.Holder,
		Digest: view.Digest, AllowUpdates: true, StandingDigest: view.Standing.Digest,
		CommandID: uuid.NewString()}))
	var state string
	if err := s.Pool.QueryRow(ctx, `
		SELECT state FROM consents WHERE transfer_session_id = $1 AND consent_type = 'UPDATE_DELIVERY'`,
		presented.TransferID).Scan(&state); err != nil {
		t.Fatalf("read the standing permission: %v", err)
	}
	if state != "CAPTURED" {
		t.Fatalf("the standing permission is %s", state)
	}
}
