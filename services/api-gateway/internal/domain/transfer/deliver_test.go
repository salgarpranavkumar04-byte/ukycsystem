package transfer_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/commit"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
)

// available carries a transfer to DELIVERY_PENDING: authorized, with a
// delivery the relier may retrieve.
func (w world) available(t *testing.T, person string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	_, transferID := w.accepted(t, person)
	// The world's own validator, so a test's options — the authorization's
	// lifetime among them — are the ones that apply.
	must(t, w.validator(t).Authorize(ctx, transferID))
	must(t, w.deliveries(t).MakeAvailable(ctx, transferID))
	return transferID
}

// deliveries is a delivery service over this world's transfer service.
func (w world) deliveries(t *testing.T) *transfer.Deliveries {
	t.Helper()
	d, err := transfer.NewDeliveries(w.svc, w.s.Keys, w.validator(t))
	must(t, err)
	return d
}

// validator is a validator over this world's transfer service.
func (w world) validator(t *testing.T) *transfer.Validator {
	t.Helper()
	v, err := transfer.NewValidator(w.svc, w.s.Pool, w.s.Registry.RegistryID(), w.s.Roots, w.s.Checks, w.s.Policies,
		transfer.ValidatorOptions{Env: "dev", Name: "testenv-world", Receipts: w.s.PresentationBinding,
			RetryAfter: 10 * time.Millisecond})
	must(t, err)
	return v
}

func (w world) retrieve(t *testing.T, transferID uuid.UUID) (transfer.Delivery, error) {
	t.Helper()
	return w.deliveries(t).Retrieve(context.Background(), transfer.RetrieveInput{
		TenantID: w.relier.ID, InstitutionID: w.relier.InstitutionID, TransferID: transferID,
		Principal: "prin_relier", CommandID: uuid.NewString(),
	})
}

// §30.17 and §22.11: the relier retrieves what it was authorized to receive.
// The claims come out of the issuer's own disclosures, are re-sealed under the
// relier's key, and open the issuer's signed commitments — so the relier
// checks the values against Bank A's signature rather than the platform's word.
func TestARelierRetrievesWhatItWasAuthorizedToReceive(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	person := "delivered-" + uuid.NewString()[:8]
	transferID := w.available(t, person)
	if got := w.state(t, transferID); got != "DELIVERY_PENDING" {
		t.Fatalf("with a delivery available: %s", got)
	}

	delivery, err := w.retrieve(t, transferID)
	must(t, err)
	if got := w.state(t, transferID); got != "DELIVERED" {
		t.Fatalf("after retrieval: %s", got)
	}
	if len(delivery.Claims) != 1 || delivery.Claims[0].Name != "subject_token" || delivery.Claims[0].Value != person {
		t.Fatalf("the claims delivered: %+v", delivery.Claims)
	}
	if delivery.IssuerInstitutionID != w.issuer.InstitutionID || delivery.PurposeCode != "ACCOUNT_OPENING" {
		t.Fatalf("the delivery: %+v", delivery)
	}
	if delivery.HolderVerification.Liveness != "PASS" || delivery.HolderVerification.HolderMatch != "PASS" ||
		delivery.HolderVerification.ProviderClass != "STAND_IN" {
		t.Fatalf("the holder summary: %+v", delivery.HolderVerification)
	}

	// The claim opens the commitment in the issuer's signed credential: the
	// relier is not taking the platform's word for the value.
	var obj struct {
		Payload portable.Payload `json:"payload"`
	}
	must(t, json.Unmarshal(delivery.Credential.Signed, &obj))
	var committed string
	for _, c := range obj.Payload.Assurance.Claims {
		if c.Name == "subject_token" {
			committed = c.Commitment
		}
	}
	salt, err := commit.DecodeSalt(delivery.Claims[0].Salt)
	must(t, err)
	digest, err := base64.RawURLEncoding.DecodeString(committed)
	must(t, err)
	if committed == "" {
		t.Fatal("the credential commits to no subject_token")
	}
	must(t, commit.Verify(commit.Commitment{Name: "subject_token", Digest: digest},
		commit.Disclosure{Name: "subject_token", Value: delivery.Claims[0].Value, Salt: salt}))

	// The presentation receipt names this relier.
	var receipt portable.PresentationReceiptPayload
	var signedObj struct {
		Payload json.RawMessage `json:"payload"`
	}
	must(t, json.Unmarshal(delivery.PresentationReceipt.Signed, &signedObj))
	must(t, json.Unmarshal(signedObj.Payload, &receipt))
	if receipt.AudienceInstitutionID != w.relier.InstitutionID.String() {
		t.Fatalf("the presentation receipt is for %s", receipt.AudienceInstitutionID)
	}

	// A second retrieval returns the same claims from the relier's own
	// custody: nothing is materialised twice, and the issuer is not asked again.
	again, err := w.retrieve(t, transferID)
	must(t, err)
	if len(again.Claims) != 1 || again.Claims[0].Value != delivery.Claims[0].Value ||
		again.Claims[0].Salt != delivery.Claims[0].Salt {
		t.Fatalf("a second retrieval returned %+v", again.Claims)
	}
	// One copy, in the relier's own custody: its tenant, its institution, and
	// a key wrapped under its own KEK.
	var (
		materialized            int
		tenantID, institutionID uuid.UUID
		keyOwner                string
	)
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT count(*) OVER (), dc.tenant_id, dc.institution_id, w.owner_institution_id
		  FROM delivered_claims dc JOIN wrapped_deks w ON w.dek_id = dc.claims_dek_id
		 WHERE dc.transfer_session_id = $1`, transferID).Scan(&materialized, &tenantID, &institutionID, &keyOwner))
	if materialized != 1 || tenantID != w.relier.ID || institutionID != w.relier.InstitutionID ||
		keyOwner != w.relier.InstitutionID.String() {
		t.Fatalf("%d copies, for tenant %s, institution %s, under %s's key",
			materialized, tenantID, institutionID, keyOwner)
	}
	var deliveryState, authorizationState string
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT d.state, a.state FROM deliveries d JOIN authorizations a ON a.authorization_id = d.authorization_id
		 WHERE d.transfer_session_id = $1`, transferID).Scan(&deliveryState, &authorizationState))
	if deliveryState != "MATERIALIZED" || authorizationState != "EXERCISED" {
		t.Fatalf("delivery %s, authorization %s", deliveryState, authorizationState)
	}
	// The relier's view is DELIVERED.
	view, err := transfer.RelierProjection(ctx, w.s.Pool, w.relier.InstitutionID, transferID)
	must(t, err)
	if view.Status != transfer.RelierDelivered {
		t.Fatalf("the relier's view: %+v", view)
	}
}

// §23.6: a holder can take back a consent that has been used. What was
// already materialised stays in the relier's custody — no one reaches into
// another institution's records — but an open delivery is revoked with its
// authorization, and nothing more is handed over.
// T-TR-16 (F30): a consent withdrawn after authorization but before retrieval
// revokes the delivery and the authorization, and leaves what was already
// delivered exactly as it was.
func TestWithdrawingAConsentStopsWhatHasNotBeenDelivered(t *testing.T) {
	ctx := context.Background()
	t.Run("before the relier retrieves", func(t *testing.T) {
		w := newWorld(t)
		sess, transferID := w.accepted(t, "withdrawn-before-"+uuid.NewString()[:8])
		must(t, w.validator(t).Authorize(ctx, transferID))
		must(t, w.deliveries(t).MakeAvailable(ctx, transferID))

		must(t, w.deliveries(t).WithdrawConsent(ctx, w.holder(t, sess), uuid.NewString()))
		var transferState, deliveryState, authorizationState, consentState, invalidation string
		must(t, w.s.Pool.QueryRow(ctx, `
			SELECT t.state, d.state, a.state, c.state, coalesce(a.invalidation_reason, '')
			  FROM credential_transfer_sessions t
			  JOIN deliveries d ON d.transfer_session_id = t.transfer_session_id
			  JOIN authorizations a ON a.authorization_id = d.authorization_id
			  JOIN consents c ON c.consent_id = a.consent_id
			 WHERE t.transfer_session_id = $1`, transferID).Scan(&transferState, &deliveryState, &authorizationState,
			&consentState, &invalidation))
		if transferState != "AUTHORIZATION_REVOKED" || deliveryState != "REVOKED" || authorizationState != "INVALIDATED" ||
			consentState != "WITHDRAWN" || invalidation != transfer.ReasonConsentWithdrawn {
			t.Fatalf("after withdrawing: transfer %s, delivery %s, authorization %s (%s), consent %s",
				transferState, deliveryState, authorizationState, invalidation, consentState)
		}
		// And nothing can be retrieved on it.
		if _, err := w.retrieve(t, transferID); reasonOf(err) != transfer.ReasonDeliveryNotAvailable {
			t.Fatalf("a revoked delivery was retrieved: %v", err)
		}
	})
	t.Run("after the relier retrieved", func(t *testing.T) {
		w := newWorld(t)
		sess, transferID := w.accepted(t, "withdrawn-after-"+uuid.NewString()[:8])
		must(t, w.validator(t).Authorize(ctx, transferID))
		must(t, w.deliveries(t).MakeAvailable(ctx, transferID))
		_, err := w.retrieve(t, transferID)
		must(t, err)

		must(t, w.deliveries(t).WithdrawConsent(ctx, w.holder(t, sess), uuid.NewString()))
		var transferState, deliveryState, consentState string
		must(t, w.s.Pool.QueryRow(ctx, `
			SELECT t.state, d.state, c.state FROM credential_transfer_sessions t
			  JOIN deliveries d ON d.transfer_session_id = t.transfer_session_id
			  JOIN authorizations a ON a.authorization_id = d.authorization_id
			  JOIN consents c ON c.consent_id = a.consent_id
			 WHERE t.transfer_session_id = $1`, transferID).Scan(&transferState, &deliveryState, &consentState))
		if consentState != "WITHDRAWN" || transferState != "DELIVERED" || deliveryState != "MATERIALIZED" {
			t.Fatalf("after withdrawing a used consent: transfer %s, delivery %s, consent %s",
				transferState, deliveryState, consentState)
		}
		// The claims the relier already holds are still its own to read.
		again, err := w.retrieve(t, transferID)
		must(t, err)
		if len(again.Claims) != 1 {
			t.Fatalf("the relier's own copy: %+v", again.Claims)
		}
	})
}

// §30.16 row 3 and §30.17 row 3: what a relier does not retrieve in time is
// over. A late retrieval is refused and expires it; a sweep does the same for
// one nobody comes back for.
// T-TR-18 (F33): a relier that never retrieves loses the delivery to its TTL.
func TestADeliveryNotRetrievedInTimeExpires(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		end  func(w world, transferID uuid.UUID)
	}{
		{"the relier comes back too late", func(w world, transferID uuid.UUID) {
			if _, err := w.retrieve(t, transferID); reasonOf(err) != transfer.ReasonAuthorizationInvalid {
				t.Fatalf("a late retrieval: %v", err)
			}
		}},
		{"the relier never comes back", func(w world, transferID uuid.UUID) {
			must(t, w.deliveries(t).Expire(ctx, transferID))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, func(o *transfer.Options) { o.AuthorizationTTL = time.Second })
			transferID := w.available(t, "too-late-"+uuid.NewString()[:8])
			w.waitPast(t, time.Now().Add(time.Second))
			tc.end(w, transferID)

			var transferState, deliveryState, authorizationState string
			must(t, w.s.Pool.QueryRow(ctx, `
				SELECT t.state, d.state, a.state FROM credential_transfer_sessions t
				  JOIN deliveries d ON d.transfer_session_id = t.transfer_session_id
				  JOIN authorizations a ON a.authorization_id = d.authorization_id
				 WHERE t.transfer_session_id = $1`, transferID).Scan(&transferState, &deliveryState, &authorizationState))
			if transferState != "DELIVERY_EXPIRED" || deliveryState != "EXPIRED" || authorizationState != "EXPIRED" {
				t.Fatalf("after expiry: transfer %s, delivery %s, authorization %s",
					transferState, deliveryState, authorizationState)
			}
			var claims int
			must(t, w.s.Pool.QueryRow(ctx, `SELECT count(*) FROM delivered_claims WHERE transfer_session_id = $1`,
				transferID).Scan(&claims))
			if claims != 0 {
				t.Fatal("an expired delivery left claims behind")
			}
		})
	}
}

// A delivery belongs to the institution it was authorized for. Another relier
// does not find it, and is told nothing about it.
// T-AZ-04 (F34): a retrieval by an institution that is not the audience is a 404,
// and the delivery is untouched.
func TestOnlyTheAudienceRetrievesADelivery(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	transferID := w.available(t, "not-yours-"+uuid.NewString()[:8])
	stranger := w.s.RelyingTenant(t)

	_, err := w.deliveries(t).Retrieve(ctx, transfer.RetrieveInput{
		TenantID: stranger.ID, InstitutionID: stranger.InstitutionID, TransferID: transferID,
		Principal: "prin_stranger", CommandID: uuid.NewString(),
	})
	if !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("another institution retrieved a delivery: %v", err)
	}
	var state string
	must(t, w.s.Pool.QueryRow(ctx, `SELECT state FROM deliveries WHERE transfer_session_id = $1`, transferID).Scan(&state))
	if state != "AVAILABLE" {
		t.Fatalf("the delivery is %s after a stranger asked", state)
	}
}

// §30.17 row 2 and §15.7 at release: a credential revoked between the
// authorization and the retrieval is not delivered on. The delivery is
// revoked, its authorization invalidated, and the relier gets nothing.
func TestACredentialRevokedBeforeRetrievalStopsTheDelivery(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	transferID := w.available(t, "revoked-late-"+uuid.NewString()[:8])
	must(t, w.s.Statuses.Revoke(ctx, credentialRequest(w, w.credentialOf(t, transferID))))
	w.trusted(t)

	if _, err := w.retrieve(t, transferID); reasonOf(err) != transfer.ReasonRevoked {
		t.Fatalf("a revoked credential was delivered: %v", err)
	}
	var transferState, deliveryState, authorizationState, invalidation string
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT t.state, d.state, a.state, coalesce(a.invalidation_reason, '') FROM credential_transfer_sessions t
		  JOIN deliveries d ON d.transfer_session_id = t.transfer_session_id
		  JOIN authorizations a ON a.authorization_id = d.authorization_id
		 WHERE t.transfer_session_id = $1`, transferID).Scan(&transferState, &deliveryState, &authorizationState,
		&invalidation))
	if transferState != "AUTHORIZATION_REVOKED" || deliveryState != "REVOKED" || authorizationState != "INVALIDATED" ||
		invalidation != "CREDENTIAL_REVOKED" {
		t.Fatalf("after the release check: transfer %s, delivery %s, authorization %s (%s)",
			transferState, deliveryState, authorizationState, invalidation)
	}
	var claims int
	must(t, w.s.Pool.QueryRow(ctx, `SELECT count(*) FROM delivered_claims WHERE transfer_session_id = $1`,
		transferID).Scan(&claims))
	if claims != 0 {
		t.Fatal("a revoked credential's claims were materialised")
	}
}

// §30.16 row 4: an authorization stops being usable when what it rests on
// stops holding — the credential's status, or either institution's standing —
// and not only when a relier turns up. The sweep ends it; the relier finds
// nothing to retrieve.
func TestAnOpenDeliveryEndsWhenWhatItRestsOnDoes(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		change     func(w world, transferID uuid.UUID)
		reason     string
		invalidate string
	}{
		{
			name: "the credential is revoked",
			change: func(w world, transferID uuid.UUID) {
				must(t, w.s.Statuses.Revoke(ctx, credentialRequest(w, w.credentialOf(t, transferID))))
			},
			reason: transfer.ReasonRevoked, invalidate: "CREDENTIAL_REVOKED",
		},
		{
			name: "the issuer is suspended",
			change: func(w world, _ uuid.UUID) {
				must(t, w.s.Governance.Suspend(ctx, trust.DecisionRequest{InstitutionID: w.issuer.InstitutionID,
					ReasonCode: "INVESTIGATION", Principal: "prin_gov", CommandID: uuid.NewString()}))
			},
			reason: transfer.ReasonIssuerSuspended, invalidate: "INSTITUTION_SUSPENDED",
		},
		{
			name: "the relier is suspended",
			change: func(w world, _ uuid.UUID) {
				must(t, w.s.Governance.Suspend(ctx, trust.DecisionRequest{InstitutionID: w.relier.InstitutionID,
					ReasonCode: "INVESTIGATION", Principal: "prin_gov", CommandID: uuid.NewString()}))
			},
			reason: transfer.ReasonRelierSuspended, invalidate: "INSTITUTION_SUSPENDED",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			transferID := w.available(t, "invalidated-"+uuid.NewString()[:8])
			tc.change(w, transferID)

			must(t, w.deliveries(t).InvalidateDue(ctx, transferID))
			var transferState, deliveryState, authorizationState, invalidation string
			must(t, w.s.Pool.QueryRow(ctx, `
				SELECT t.state, d.state, a.state, coalesce(a.invalidation_reason, '')
				  FROM credential_transfer_sessions t
				  JOIN deliveries d ON d.transfer_session_id = t.transfer_session_id
				  JOIN authorizations a ON a.authorization_id = d.authorization_id
				 WHERE t.transfer_session_id = $1`, transferID).Scan(&transferState, &deliveryState,
				&authorizationState, &invalidation))
			if transferState != "AUTHORIZATION_REVOKED" || deliveryState != "REVOKED" ||
				authorizationState != "INVALIDATED" || invalidation != tc.invalidate {
				t.Fatalf("after %s: transfer %s, delivery %s, authorization %s (%s)",
					tc.name, transferState, deliveryState, authorizationState, invalidation)
			}
			if _, err := w.retrieve(t, transferID); reasonOf(err) != transfer.ReasonDeliveryNotAvailable {
				t.Fatalf("an invalidated authorization was retrieved: %v", err)
			}
		})
	}
}

// Withdrawal is for a holder the platform has verified, and for a consent that
// has been used. Nothing else withdraws.
func TestOnlyAVerifiedHolderWithdrawsAUsedConsent(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	sess, transferID := w.accepted(t, "not-yet-used-"+uuid.NewString()[:8])

	// Before the consent is used there is nothing to withdraw; revocation is
	// what takes it back at this point.
	if err := w.deliveries(t).WithdrawConsent(ctx, w.holder(t, sess), uuid.NewString()); reasonOf(err) !=
		transfer.ReasonConsentNotOpen && !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("a consent that was never used was withdrawn: %v", err)
	}
	must(t, w.validator(t).Authorize(ctx, transferID))
	must(t, w.deliveries(t).MakeAvailable(ctx, transferID))

	lower := w.holder(t, sess)
	lower.Scope = transfer.ScopeSelected
	if err := w.deliveries(t).WithdrawConsent(ctx, lower, uuid.NewString()); reasonOf(err) != transfer.ReasonHolderScope {
		t.Fatalf("a holder at %s withdrew a consent: %v", lower.Scope, err)
	}
	if err := w.deliveries(t).WithdrawConsent(ctx, w.holder(t, sess), ""); err == nil {
		t.Fatal("a withdrawal without a command was accepted")
	}
	// Withdrawn once, it is withdrawn: a second withdrawal is refused rather
	// than recorded again.
	must(t, w.deliveries(t).WithdrawConsent(ctx, w.holder(t, sess), uuid.NewString()))
	if err := w.deliveries(t).WithdrawConsent(ctx, w.holder(t, sess), uuid.NewString()); reasonOf(err) !=
		transfer.ReasonConsentNotOpen {
		t.Fatalf("a consent was withdrawn twice: %v", err)
	}
}

// §30.14, AUTHORIZED → AUTHORIZATION_REVOKED: a credential revoked between the
// authorization and the delivery being made available never gets a delivery at
// all. The authorization is invalidated where it stands.
func TestNoDeliveryIsMadeAvailableOnGroundThatHasMoved(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	_, transferID := w.accepted(t, "moved-under-"+uuid.NewString()[:8])
	must(t, w.validator(t).Authorize(ctx, transferID))
	must(t, w.s.Statuses.Revoke(ctx, credentialRequest(w, w.credentialOf(t, transferID))))

	must(t, w.deliveries(t).MakeAvailable(ctx, transferID))
	var (
		state, authorizationState, invalidation string
		deliveries                              int
	)
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT t.state, a.state, coalesce(a.invalidation_reason, ''),
		       (SELECT count(*) FROM deliveries d WHERE d.transfer_session_id = t.transfer_session_id)
		  FROM credential_transfer_sessions t JOIN authorizations a ON a.transfer_session_id = t.transfer_session_id
		 WHERE t.transfer_session_id = $1`, transferID).Scan(&state, &authorizationState, &invalidation, &deliveries))
	if state != "AUTHORIZATION_REVOKED" || authorizationState != "INVALIDATED" || invalidation != "CREDENTIAL_REVOKED" ||
		deliveries != 0 {
		t.Fatalf("transfer %s, authorization %s (%s), %d deliveries", state, authorizationState, invalidation, deliveries)
	}
	// And the relier finds nothing to retrieve, which is the whole answer.
	if _, err := w.retrieve(t, transferID); !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("a transfer with no delivery answered: %v", err)
	}
}
