//go:build dev

package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/testenv"
	"ukyc/services/api-gateway/internal/verifier"
)

// E2E-03 (Flow D): an issuer's signing key is compromised.
//
// The whole point of recording *when* a key went bad is that it divides the
// credentials it signed in two. Everything receipted before the window is
// still worth exactly what it was worth — a bank that relied on it last year
// did nothing wrong, and saying otherwise would make every compromise an
// avalanche. Everything inside the window is suspect, because nobody can tell
// whether the issuer or the thief signed it.
//
// So the test issues two credentials under one key, puts the window between
// them, and asserts the line holds in all three places it has to: the
// verifier's verdict, the reliance the platform suspends, and the notice each
// relier is sent. Then Bank A registers a fresh key, issues under it, and the
// old credential that was never in doubt is checked once more.
func TestE2E03AKeyCompromiseSuspectsItsWindowAndSparesHistory(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)

	// Two customers, each verified by Bank A and relied on by Bank B. Both
	// credentials are signed by the same key, at different positions in the
	// transparency log.
	before := s.Linked(t, issuer, relier, "e2e03-before-"+uuid.NewString()[:8])
	after := s.Linked(t, issuer, relier, "e2e03-after-"+uuid.NewString()[:8])

	earlySeq := receiptSeq(t, s, before.CredentialID)
	lateSeq := receiptSeq(t, s, after.CredentialID)
	if earlySeq >= lateSeq {
		t.Fatalf("the receipts are at %d and %d; the test needs one credential logged after the other",
			earlySeq, lateSeq)
	}

	// Both verify before anything goes wrong, so the difference below is the
	// compromise and nothing else.
	for _, c := range []struct {
		what string
		id   uuid.UUID
	}{{"the earlier credential", before.CredentialID}, {"the later credential", after.CredentialID}} {
		if res := verifyCredential(t, s, issuer.InstitutionID, c.id); res.Verdict != verifier.Valid {
			t.Fatalf("%s does not verify before the compromise: %s %v", c.what, res.Verdict, res.ReasonCodes)
		}
	}

	// Bank A declares the compromise from the later credential's own position:
	// everything from there on is in doubt.
	key, err := trust.LoadKey(ctx, s.Pool, s.Registry.RegistryID(), issuer.CredentialKey.KeyID())
	must(t, err)
	must(t, s.Governance.DeclareKeyCompromise(ctx, trust.KeyCompromiseRequest{
		KeyID: key.KeyID, CompromisedSinceLogSeq: lateSeq, Principal: "prin_gov", CommandID: uuid.NewString()}))
	_, _, err = s.Registry.IssueCheckpoint(ctx)
	must(t, err)

	// ---- the verifier's verdict, which is the one a relier acts on
	if res := verifyCredential(t, s, issuer.InstitutionID, before.CredentialID); res.Verdict != verifier.Valid {
		t.Fatalf("the credential receipted at %d, before the window opened at %d, is %s %v — "+
			"historical verification is not preserved", earlySeq, lateSeq, res.Verdict, res.ReasonCodes)
	}
	res := verifyCredential(t, s, issuer.InstitutionID, after.CredentialID)
	if res.Verdict == verifier.Valid {
		t.Fatalf("the credential receipted at %d, inside the window, still verifies", lateSeq)
	}
	if !contains(res.ReasonCodes, verifier.ReasonCompromiseWindow) {
		t.Fatalf("the window credential is %s for %v, want %s", res.Verdict, res.ReasonCodes,
			verifier.ReasonCompromiseWindow)
	}

	// ---- the reliance the platform suspends, which is what stops Bank B
	// relying on it tomorrow without Bank B having to notice anything
	s.Route(t, issuer.ID, s.Platform)
	if state := linkState(t, s, after.LinkID); state != string(reliance.StateSuspended) {
		t.Fatalf("the link on the suspect credential is %s", state)
	}
	if state := linkState(t, s, before.LinkID); state != string(reliance.StateActive) {
		t.Fatalf("the link on the credential outside the window is %s; a compromise that suspended "+
			"every reliance would make the window meaningless", state)
	}

	// ---- the notice. Both reliances are told, because a relier whose
	// credential sits outside the window still wants to know its issuer lost a
	// key — but each notice carries its *own* class, so the relier can tell
	// "yours is in question" from "yours is not", and only the first was acted
	// on. The notice names the recipient's own link and a reason class, never
	// the issuer's own reason code.
	notices, err := s.Notices.List(ctx, relier.ID, false, 50)
	must(t, err)
	classes := map[uuid.UUID]string{}
	for _, n := range notices {
		if n.Type != reliance.NoticeKeyCompromise {
			continue
		}
		if existing, seen := classes[n.SubjectID]; seen {
			t.Fatalf("link %s was told twice about one compromise (%s, %s)", n.SubjectID, existing, n.ReasonClass)
		}
		classes[n.SubjectID] = n.ReasonClass
	}
	if classes[after.LinkID] != reliance.ClassInSuspectWindow {
		t.Fatalf("the suspect link was told %q, want %s", classes[after.LinkID], reliance.ClassInSuspectWindow)
	}
	if classes[before.LinkID] != reliance.ClassOutsideWindow {
		t.Fatalf("the historical link was told %q, want %s", classes[before.LinkID], reliance.ClassOutsideWindow)
	}
	if len(classes) != 2 {
		t.Fatalf("%d links were told about the compromise, want both of this issuer's", len(classes))
	}

	// ---- Bank A recovers. This is Flow D's *emergency* registration, and the
	// registry refuses to let it be anything else: a replacement key normally
	// carries a continuity signature from the key it succeeds, and the
	// compromised key cannot give one, because a continuity signature from a
	// key somebody else may hold would be worth nothing. So the new key stands
	// on proof of possession and the institution admin's co-signature alone —
	// which is why the emergency path has a governance delay modelled against
	// it (§26.2) rather than being the ordinary way to rotate.
	if _, err := s.TryRegisterKey(t, issuer.InstitutionID, issuer.Admin, signing.PurposeCredentialSigning, 9,
		issuer.CredentialKey); reasonOf(err) != "CONTINUITY_SIGNATURE_INVALID" {
		t.Fatalf("a compromised key vouched for its successor's continuity: %v", err)
	}
	replacement := s.RegisterKey(t, issuer.InstitutionID, issuer.Admin, signing.PurposeCredentialSigning, 2, nil)
	// And it waits (P2.9): an emergency replacement activates only after the
	// registry has moved on by the delay it was registered under, so a stolen
	// admin key cannot install a successor and use it in the same breath.
	err = s.Governance.ActivateKey(ctx, trust.KeyDecisionRequest{KeyID: replacement.KeyID(),
		Principal: "prin_testenv-governance", CommandID: uuid.NewString()})
	if reasonOf(err) != trust.ReasonRotationDelay {
		t.Fatalf("an emergency replacement activated at once: %v", err)
	}
	// The registry moves on the way it does in life — another institution
	// joins — and the replacement may then be activated.
	s.IssuingTenant(t, false)
	s.ActivateKey(t, replacement.KeyID())
	agents.Add(t, issuer.InstitutionID, "dev", replacement, issuer.StatusKey)

	recovered, _ := s.IssuedBound(t, issuer, "e2e03-recovered-"+uuid.NewString()[:8])
	// The new credential's receipt sits past the last checkpoint, and a
	// verifier will not accept a receipt it cannot place: the registry is
	// checkpointed again before anyone judges it.
	_, _, err = s.Registry.IssueCheckpoint(ctx)
	must(t, err)
	fresh := verifyCredential(t, s, issuer.InstitutionID, recovered)
	if fresh.Verdict != verifier.Valid {
		t.Fatalf("a credential issued under the replacement key is %s %v", fresh.Verdict, fresh.ReasonCodes)
	}
	if fresh.KeyID != replacement.KeyID() {
		t.Fatalf("the replacement credential was signed by %s, want the new key %s", fresh.KeyID, replacement.KeyID())
	}

	// ---- and the credential that was never in doubt is still not in doubt,
	// after a revocation, a registration, an activation and a checkpoint.
	if res := verifyCredential(t, s, issuer.InstitutionID, before.CredentialID); res.Verdict != verifier.Valid {
		t.Fatalf("after the recovery the historical credential is %s %v", res.Verdict, res.ReasonCodes)
	}
}

// receiptSeq is a credential's position in the transparency log, which is what
// a compromise window is measured in — never a timestamp, because a thief
// controls the clock on the machine they stole the key from.
func receiptSeq(t *testing.T, s *testenv.Stack, credentialID uuid.UUID) int64 {
	t.Helper()
	var seq int64
	if err := s.Pool.QueryRow(context.Background(),
		`SELECT receipt_log_seq FROM credentials WHERE credential_id = $1`, credentialID).Scan(&seq); err != nil {
		t.Fatalf("read the receipt position: %v", err)
	}
	return seq
}

// verifyCredential is a relier checking a credential for itself: the signed
// bytes, the receipt, a snapshot of the registry, nothing of the issuer's.
func verifyCredential(t *testing.T, s *testenv.Stack, issuerInstitution, credentialID uuid.UUID) verifier.Result {
	t.Helper()
	ctx := context.Background()
	v, err := verifier.New(verifier.Config{Environment: "dev", Version: "ukyc-verifier-v1"})
	must(t, err)
	var signed, sig, receiptRaw []byte
	if err := s.Pool.QueryRow(ctx, `SELECT signed_bytes, signature, receipt FROM credentials
		 WHERE credential_id = $1`, credentialID).Scan(&signed, &sig, &receiptRaw); err != nil {
		t.Fatalf("read the credential: %v", err)
	}
	receiptSigned, receiptSig := storedReceipt(t, receiptRaw)
	return v.Verify(verifier.Envelope{Signed: signed, Sig: sig, ReceiptSigned: receiptSigned, ReceiptSig: receiptSig},
		s.Snapshot(t))
}

func storedReceipt(t *testing.T, raw []byte) (signed, sig []byte) {
	t.Helper()
	var stored credential.StoredReceipt
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("read the issuance receipt: %v", err)
	}
	return decodeB64(t, stored.SignedBytes), decodeB64(t, stored.Sig)
}

func linkState(t *testing.T, s *testenv.Stack, linkID uuid.UUID) string {
	t.Helper()
	var state string
	if err := s.Pool.QueryRow(context.Background(), `SELECT state FROM reliance_links WHERE link_id = $1`,
		linkID).Scan(&state); err != nil {
		t.Fatalf("read the link: %v", err)
	}
	return state
}

func reasonOf(err error) string {
	var e *fsm.Error
	if errors.As(err, &e) {
		return e.Reason
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

func contains(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}
