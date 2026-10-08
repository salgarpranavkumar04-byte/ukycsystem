package transfer_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
)

// accepted carries a transfer to PRE_DISCLOSURE_ACCEPTED, where only the
// re-checks stand between it and an authorization.
func (w world) accepted(t *testing.T, person string) (transfer.Session, uuid.UUID) {
	t.Helper()
	sess, transferID := w.verified(t, person)
	must(t, w.s.Validator.PreDisclose(context.Background(), transferID))
	return sess, transferID
}

func (w world) receipt(t *testing.T, transferID uuid.UUID) portable.PresentationReceiptPayload {
	t.Helper()
	var raw []byte
	must(t, w.s.Pool.QueryRow(context.Background(), `
		SELECT presentation_receipt FROM credential_transfer_sessions WHERE transfer_session_id = $1`,
		transferID).Scan(&raw))
	var stored transfer.StoredReceipt
	must(t, json.Unmarshal(raw, &stored))
	signed, sig, err := stored.Receipt()
	must(t, err)
	// The receipt is read as a relier reads it: verify the platform's
	// signature over the exact bytes, then trust what they say.
	key := signing.Key{KeyID: w.s.PresentationBinding.KeyID(), Purpose: signing.PurposePresentationBinding,
		Algorithm: signing.Ed25519, Public: w.s.PresentationBinding.PublicKey()}
	obj, err := signing.Verify(key, signing.CtxPresentationReceipt, signed, sig)
	must(t, err)
	if obj.Hdr.Typ != portable.PresentationReceiptHeaderType {
		t.Fatalf("the receipt is a %s", obj.Hdr.Typ)
	}
	var payload portable.PresentationReceiptPayload
	must(t, json.Unmarshal(obj.Payload, &payload))
	return payload
}

// §30.14 row 24, §24.5 and §15.5: everything is checked again, and then the
// authorization is written, the consent consumed, the evidence spent and the
// presentation receipt signed — in one unit. The receipt names this relier and
// this credential, so a credential replayed elsewhere carries no receipt.
func TestAuthorizationSpendsTheConsentAndSignsAReceipt(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	person := "authorized-" + uuid.NewString()[:8]
	_, transferID := w.accepted(t, person)

	must(t, w.s.Validator.Authorize(ctx, transferID))
	if got := w.state(t, transferID); got != "AUTHORIZED" {
		t.Fatalf("after authorization: %s", got)
	}

	var (
		authorizationID, consentID, audience uuid.UUID
		state, action, purpose               string
		claims                               []string
		credentialDigest                     []byte
		maxMaterializations                  int
	)
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT a.authorization_id, a.state, a.consent_id, a.audience_institution_id, a.purpose_code, a.action,
		       a.disclosed_claims, a.credential_digest, a.max_materializations
		  FROM authorizations a WHERE a.transfer_session_id = $1`, transferID).Scan(&authorizationID, &state, &consentID,
		&audience, &purpose, &action, &claims, &credentialDigest, &maxMaterializations))
	if state != "ISSUED" || audience != w.relier.InstitutionID || purpose != "ACCOUNT_OPENING" ||
		action != "MATERIALIZE_CLAIMS" || maxMaterializations != 1 {
		t.Fatalf("the authorization: %s %s %s %s", state, audience, purpose, action)
	}
	if len(claims) != 1 || claims[0] != "subject_token" {
		t.Fatalf("the authorization discloses %v", claims)
	}

	// The consent is spent, by this authorization and once.
	var consentState string
	var consumedBy uuid.UUID
	must(t, w.s.Pool.QueryRow(ctx, `SELECT state, consumed_by FROM consents WHERE consent_id = $1`,
		consentID).Scan(&consentState, &consumedBy))
	if consentState != string(consent.StateConsumed) || consumedBy != authorizationID {
		t.Fatalf("the consent is %s, consumed by %s", consentState, consumedBy)
	}
	// And so is every piece of evidence the authorization rests on.
	var unspent int
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM evidence WHERE transfer_session_id = $1 AND (state <> 'CONSUMED' OR consumed_by <> $2)`,
		transferID, authorizationID).Scan(&unspent))
	if unspent != 0 {
		t.Fatalf("%d evidence records were not spent by the authorization", unspent)
	}

	// The receipt: signed by the platform's presentation_binding key, naming
	// this relier, this credential, this consent and the capture behind it.
	receipt := w.receipt(t, transferID)
	if receipt.PresentationID != transferID.String() || receipt.AudienceInstitutionID != w.relier.InstitutionID.String() ||
		receipt.ConsentID != consentID.String() || receipt.PurposeCode != "ACCOUNT_OPENING" {
		t.Fatalf("the receipt: %+v", receipt)
	}
	if receipt.CredentialDigest != base64.RawURLEncoding.EncodeToString(credentialDigest) {
		t.Fatalf("the receipt names credential %s, the authorization %x", receipt.CredentialDigest, credentialDigest)
	}
	if receipt.HolderVerification.Result != "PASS" || receipt.HolderVerification.CaptureID == "" ||
		receipt.HolderVerification.LivenessEvidenceDigest == "" || receipt.HolderVerification.MatchEvidenceDigest == "" {
		t.Fatalf("the receipt's holder verification: %+v", receipt.HolderVerification)
	}
	// Nothing of the person, and no score or distance, is in it.
	raw, err := json.Marshal(receipt)
	must(t, err)
	for _, leak := range []string{person, "score", "distance", "similarity", "ppm"} {
		if bytesContains(raw, leak) {
			t.Errorf("the receipt carries %q: %s", leak, raw)
		}
	}
	// The relier sees that it was authorized.
	view, err := transfer.RelierProjection(ctx, w.s.Pool, w.relier.InstitutionID, transferID)
	must(t, err)
	if view.Status != transfer.RelierAuthorized {
		t.Fatalf("the relier's view: %+v", view)
	}
}

func bytesContains(raw []byte, want string) bool {
	return len(want) > 0 && len(raw) >= len(want) && stringIndex(string(raw), want) >= 0
}

func stringIndex(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// A LINK_ONLY transfer authorizes the link and nothing else: no claim is
// disclosed, because none was ever asked for (§15.10, §23.3).
func TestALinkOnlyTransferDisclosesNothing(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	person := "linked-" + uuid.NewString()[:8]
	sess, transferID := w.captured(t, person, func(in *transfer.RequestInput) {
		in.LinkOnly, in.Purpose = true, "LINK_EXISTING_RELATIONSHIP"
	})
	challenge, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
	must(t, err)
	must(t, w.capture(t, sess, challenge, person))
	must(t, w.s.Validator.PreDisclose(ctx, transferID))
	must(t, w.s.Validator.Authorize(ctx, transferID))

	var (
		action string
		claims []string
	)
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT action, disclosed_claims FROM authorizations WHERE transfer_session_id = $1`,
		transferID).Scan(&action, &claims))
	if action != "LINK_ONLY" || len(claims) != 0 {
		t.Fatalf("a link-only authorization: %s %v", action, claims)
	}
	if receipt := w.receipt(t, transferID); len(receipt.DisclosedClaims) != 0 {
		t.Fatalf("the receipt discloses %v", receipt.DisclosedClaims)
	}
}

// §15.7: the re-checks read PostgreSQL at the moment of authorizing. A
// credential revoked, or a consent taken back, between acceptance and
// authorization stops it — and nothing is disclosed.
// T-TR-15 (F29): a consent revoked before authorization stops it at the §15.7
// re-check, in the authorizing transaction.
func TestTheReChecksStopAnAuthorizationThatIsNoLongerTrue(t *testing.T) {
	ctx := context.Background()
	t.Run("the credential was revoked", func(t *testing.T) {
		w := newWorld(t)
		person := "revoked-mid-" + uuid.NewString()[:8]
		_, transferID := w.accepted(t, person)
		// The issuer revokes it after the relier accepted, and publishes the
		// list that says so.
		must(t, w.s.Statuses.Revoke(ctx, credentialRequest(w, w.credentialOf(t, transferID))))
		w.trusted(t)

		must(t, w.s.Validator.Authorize(ctx, transferID))
		if got := w.state(t, transferID); got != "CREDENTIAL_REVOKED" {
			t.Fatalf("after the re-check: %s", got)
		}
		var authorizations int
		must(t, w.s.Pool.QueryRow(ctx, `SELECT count(*) FROM authorizations WHERE transfer_session_id = $1`,
			transferID).Scan(&authorizations))
		if authorizations != 0 {
			t.Fatal("a revoked credential was authorized")
		}
	})
	t.Run("the consent was taken back by another path", func(t *testing.T) {
		w := newWorld(t)
		_, transferID := w.accepted(t, "withdrawn-"+uuid.NewString()[:8])
		var consentID uuid.UUID
		must(t, w.s.Pool.QueryRow(ctx, `SELECT consent_id FROM consents
			 WHERE transfer_session_id = $1 AND consent_type = $2`,
			transferID, disclosure).Scan(&consentID))
		must(t, w.s.Consents.Revoke(ctx, consent.RevokeRequest{TenantID: w.s.Platform, ConsentID: consentID,
			Reason: consent.ReasonHolderRevoked, Actor: applier.Actor{Kind: fsm.ActorHolder, ID: "holder:elsewhere"},
			CommandID: uuid.NewString()}))

		must(t, w.s.Validator.Authorize(ctx, transferID))
		if got := w.state(t, transferID); got != "CONSENT_REVOKED" {
			t.Fatalf("after the re-check: %s", got)
		}
		var authorizations int
		must(t, w.s.Pool.QueryRow(ctx, `SELECT count(*) FROM authorizations WHERE transfer_session_id = $1`,
			transferID).Scan(&authorizations))
		if authorizations != 0 {
			t.Fatal("a revoked consent was consumed by an authorization")
		}
	})
	t.Run("the holder took their consent back", func(t *testing.T) {
		w := newWorld(t)
		sess, transferID := w.accepted(t, "regret-"+uuid.NewString()[:8])
		must(t, w.svc.RevokeConsent(ctx, w.holder(t, sess), uuid.NewString()))

		must(t, w.s.Validator.Authorize(ctx, transferID))
		if got := w.state(t, transferID); got != "CONSENT_REVOKED" {
			t.Fatalf("after revoking: %s", got)
		}
	})
}

// A deployment that cannot sign presentation receipts authorizes nothing: a
// relier never accepts a bare credential, so there is nothing to hand it.
// T-TR-17 (F32): with no receipt signer the transfer waits at
// PRE_DISCLOSURE_ACCEPTED and nothing is authorized.
func TestWithoutAReceiptSignerNothingIsAuthorized(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	_, transferID := w.accepted(t, "unsigned-"+uuid.NewString()[:8])

	unsigned, err := transfer.NewValidator(w.svc, w.s.Pool, w.s.Registry.RegistryID(), w.s.Roots, w.s.Checks, w.s.Policies,
		transfer.ValidatorOptions{Env: "dev", Name: "no-receipts"})
	must(t, err)
	// It says what is missing, rather than failing somewhere inside signing.
	if err := unsigned.Authorize(ctx, transferID); reasonOf(err) != "PRESENTATION_RECEIPTS_UNAVAILABLE" {
		t.Fatalf("with no receipt signer: %v", err)
	}
	if got := w.state(t, transferID); got != "PRE_DISCLOSURE_ACCEPTED" {
		t.Fatalf("after the refusal: %s", got)
	}
}

// §30.14 has no INCONCLUSIVE from PRE_DISCLOSURE_ACCEPTED, and the platform's
// own staleness is not the holder's fault: with nothing fresh to judge by,
// authorization decides nothing and the transfer stays where it is for the
// next attempt.
func TestStaleTrustDataDefersAnAuthorizationRatherThanEndingIt(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	_, transferID := w.accepted(t, "stale-"+uuid.NewString()[:8])

	// A validator whose view of the registry is unavailable: the credential is
	// as it was, but nothing can be judged against it now.
	blind, err := transfer.NewValidator(w.svc, unreadableRegistry{w.s.Pool}, w.s.Registry.RegistryID(), w.s.Roots,
		w.s.Checks, w.s.Policies,
		transfer.ValidatorOptions{Env: "dev", Name: "blind", Receipts: w.s.PresentationBinding})
	must(t, err)
	must(t, blind.Authorize(ctx, transferID))
	if got := w.state(t, transferID); got != "PRE_DISCLOSURE_ACCEPTED" {
		t.Fatalf("with nothing to judge by: %s", got)
	}
	var authorizations int
	must(t, w.s.Pool.QueryRow(ctx, `SELECT count(*) FROM authorizations WHERE transfer_session_id = $1`,
		transferID).Scan(&authorizations))
	if authorizations != 0 {
		t.Fatal("a transfer was authorized on trust data that could not be read")
	}
	// And the same transfer authorizes once the platform can see again.
	must(t, w.validator(t).Authorize(ctx, transferID))
	if got := w.state(t, transferID); got != "AUTHORIZED" {
		t.Fatalf("after the platform could see again: %s", got)
	}
}

// unreadableRegistry is the verifier's pool with the registry taken away: the
// checkpoint and the entries cannot be read, so no snapshot can be built.
type unreadableRegistry struct{ *pgxpool.Pool }

func (unreadableRegistry) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("the registry cannot be read")
}

func (unreadableRegistry) QueryRow(context.Context, string, ...any) pgx.Row { return erroringRow{} }

type erroringRow struct{}

func (erroringRow) Scan(...any) error { return errors.New("the registry cannot be read") }
