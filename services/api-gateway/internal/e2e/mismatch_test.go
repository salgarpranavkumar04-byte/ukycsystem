//go:build dev

package e2e_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/testenv"
)

// E2E-04 (Flow E): a live person presenting someone else's credential.
//
// This is the attack the whole single-capture design exists to stop. The
// credential is genuine, unexpired and unrevoked; the person in front of the
// camera is really there and really alive; they are simply not the person the
// credential is about — a share code that was phished, or handed over under
// pressure.
//
// Everything about the run has to say "no" without saying why to the wrong
// people: the relier learns the presentation did not complete and nothing
// about whose fault it was, the issuer is not told who asked, and the
// credential itself is untouched, because a throttle is not a status.
func TestE2E04ALivePersonWhoIsNotTheHolderGetsNothing(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)

	holder := "e2e04-holder-" + uuid.NewString()[:8]
	credentialID, blockID := s.IssuedBound(t, issuer, holder)

	// The presentation reaches validation: the credential really is good.
	presented := s.Requested(t, issuer, relier, credentialID, blockID, holder)
	if state := transferState(t, s, presented.TransferID); state != "CREDENTIAL_VALIDATED" {
		t.Fatalf("before the capture the transfer is %s", state)
	}

	// Somebody else answers the challenge, live and in one capture.
	impostor := "e2e04-impostor-" + uuid.NewString()[:8]
	must(t, s.Attempt(t, presented, impostor))

	// ---- the transfer is over, and over for the right reason
	if state := transferState(t, s, presented.TransferID); state != "HOLDER_MISMATCH" {
		t.Fatalf("the transfer is %s, want HOLDER_MISMATCH", state)
	}

	// Liveness passed and the match did not, on one capture: the platform is
	// saying "a real person, not this one", which is the only answer that
	// distinguishes this from a photograph.
	findings := map[string]string{}
	captures := map[string]uuid.UUID{}
	rows, err := s.Pool.Query(ctx, `SELECT evidence_type, result, capture_id FROM evidence
		 WHERE transfer_session_id = $1 AND evidence_type IN ('LIVENESS', 'HOLDER_MATCH')`, presented.TransferID)
	must(t, err)
	for rows.Next() {
		var typ, result string
		var capture *uuid.UUID
		must(t, rows.Scan(&typ, &result, &capture))
		findings[typ] = result
		if capture != nil {
			captures[typ] = *capture
		}
	}
	rows.Close()
	if findings["LIVENESS"] != "PASS" || findings["HOLDER_MATCH"] != "FAIL" {
		t.Fatalf("liveness %s and match %s; the test needs a live person who is not the holder",
			findings["LIVENESS"], findings["HOLDER_MATCH"])
	}
	if captures["LIVENESS"] != captures["HOLDER_MATCH"] {
		t.Fatal("the two findings came from different captures, so neither says anything about the other")
	}

	// ---- nothing was authorized, delivered or relied upon
	for _, table := range []string{"authorizations", "deliveries", "delivered_claims"} {
		if n := count(t, s, `SELECT count(*) FROM `+table+` WHERE transfer_session_id = $1`,
			presented.TransferID); n != 0 {
			t.Fatalf("%d rows of %s after a mismatch", n, table)
		}
	}
	if n := count(t, s, `SELECT count(*) FROM reliance_links WHERE tenant_id = $1`, relier.ID); n != 0 {
		t.Fatal("a reliance link exists on a presentation that failed")
	}

	// The consent the holder gave is spent as failed, not left open for a
	// second attempt to ride on.
	var consentState string
	must(t, s.Pool.QueryRow(ctx, `SELECT state FROM consents WHERE transfer_session_id = $1
		 AND consent_type = 'TRANSFER_DISCLOSURE'`, presented.TransferID).Scan(&consentState))
	if consentState == "GRANTED" || consentState == "CAPTURED" {
		t.Fatalf("the consent is still %s after the presentation failed", consentState)
	}

	// ---- the credential is untouched. The person it belongs to did nothing
	// wrong, and a failed presentation by somebody else must not cost them
	// their credential.
	var credentialState string
	must(t, s.Pool.QueryRow(ctx, `SELECT state FROM credentials WHERE credential_id = $1`,
		credentialID).Scan(&credentialState))
	if credentialState != "ACTIVE" {
		t.Fatalf("the credential is %s after someone else failed to present it", credentialState)
	}

	// ---- the relier is told the presentation did not complete, in the same
	// words it would get for a holder who simply walked away. It is not told
	// that the credential was good, nor that the person was live, nor that the
	// face did not match — any of which would make this a probing oracle.
	view, err := transfer.RelierProjection(ctx, s.Pool, relier.InstitutionID, presented.TransferID)
	must(t, err)
	if view.Status != transfer.RelierNotCompleted || view.CoarseReason != transfer.CoarseVerificationFailed {
		t.Fatalf("the relier sees %s/%s", view.Status, view.CoarseReason)
	}
	if view.IssuerInstitutionID != nil {
		t.Fatal("the relier was told which institution issued a credential it was never shown")
	}

	// ---- and the lineage is throttled, so the share code cannot be worked
	// through by trial and error.
	// §30.14's cap is five failures in the window; one has happened, so four
	// more close it. Each is a whole fresh presentation, which is the point:
	// the throttle is on the lineage, not on a session the attacker controls.
	const cap = 5
	for range cap - 1 {
		again := s.Requested(t, issuer, relier, credentialID, blockID, holder)
		must(t, s.Attempt(t, again, "e2e04-impostor-"+uuid.NewString()[:8]))
	}
	locked := s.Requested(t, issuer, relier, credentialID, blockID, holder)
	err = s.Attempt(t, locked, "e2e04-impostor-"+uuid.NewString()[:8])
	if !errors.Is(err, transfer.ErrLineageLocked) {
		t.Fatalf("attempt %d on the same lineage was not refused: %v", cap+1, err)
	}
	// Still a throttle and still not a status.
	must(t, s.Pool.QueryRow(ctx, `SELECT state FROM credentials WHERE credential_id = $1`,
		credentialID).Scan(&credentialState))
	if credentialState != "ACTIVE" {
		t.Fatalf("the lock changed the credential to %s", credentialState)
	}
}

func transferState(t *testing.T, s *testenv.Stack, transferID uuid.UUID) string {
	t.Helper()
	var state string
	if err := s.Pool.QueryRow(context.Background(), `SELECT state FROM credential_transfer_sessions
		 WHERE transfer_session_id = $1`, transferID).Scan(&state); err != nil {
		t.Fatalf("read the transfer: %v", err)
	}
	return state
}
