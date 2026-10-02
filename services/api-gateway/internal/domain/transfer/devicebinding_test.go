package transfer_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/portable"
)

// P2.4: the receipt carries what the holder's own device approved, and a relier
// can check it without trusting the platform's word.
//
// This is the end of the chain the epic exists for. The platform can forge its
// own record of a presentation; it cannot forge a signature from a key it has
// never held, and because the binding is the challenge, it cannot move such a
// signature to a different presentation either.
func TestTheReceiptCarriesWhatTheHoldersDeviceApproved(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	person := "device-" + uuid.NewString()[:8]
	cred, blockID := w.s.IssuedBound(t, w.issuer, person)
	presented := w.s.Requested(t, w.issuer, w.relier, cred, blockID, person)

	// What the holder is asked to approve: the disclosure itself.
	binding, err := w.svc.PresentationBinding(ctx, presented.Holder.Holder)
	must(t, err)
	if len(binding) != sha256.Size {
		t.Fatalf("the binding is %d bytes, want a digest", len(binding))
	}

	// A proof of something else is refused.
	other := sha256.Sum256([]byte("a different presentation"))
	if err := w.svc.RecordDeviceProof(ctx, presented.Holder.Holder, uuid.Must(uuid.NewV7()), true,
		other[:], time.Now()); reasonOf(err) != transfer.ReasonBindingMismatch {
		t.Fatalf("a proof of another presentation was recorded: %v", err)
	}
	// A proof that did not verify the person is not a holder binding at all.
	if err := w.svc.RecordDeviceProof(ctx, presented.Holder.Holder, uuid.Must(uuid.NewV7()), false,
		binding, time.Now()); err == nil {
		t.Fatal("a proof that only showed possession was recorded as a holder binding")
	}
	// The real one is.
	deviceKey := uuid.Must(uuid.NewV7())
	must(t, w.svc.RecordDeviceProof(ctx, presented.Holder.Holder, deviceKey, true, binding, time.Now()))

	// The holder finishes the presentation, and the receipt carries the binding.
	must(t, w.s.Attempt(t, presented, person))
	w.s.Deliver(t, presented.TransferID)
	delivery := w.s.Retrieve(t, w.relier, presented.TransferID)

	var receipt struct {
		Payload portable.PresentationReceiptPayload `json:"payload"`
	}
	must(t, json.Unmarshal(delivery.PresentationReceipt.Signed, &receipt))
	bound := receipt.Payload.DeviceBinding
	if bound == nil {
		t.Fatal("the receipt carries no device binding although the holder's device approved it")
	}
	if bound.Method != portable.HolderBindingDeviceKey || !bound.UserVerified {
		t.Fatalf("the binding says %+v", *bound)
	}
	// The relier's own check: rebuild the digest from the receipt's own fields
	// and compare. Nothing here trusts the platform.
	rebuilt := rebuildBinding(t, receipt.Payload)
	if bound.BindingDigest != rebuilt {
		t.Fatalf("the binding digest is %s; rebuilt from the receipt it is %s", bound.BindingDigest, rebuilt)
	}
}

// A presentation the holder's device never approved carries no binding, rather
// than an empty one: a relier must not be shown a claim nothing stands behind.
func TestAReceiptWithoutADeviceCarriesNoBinding(t *testing.T) {
	w := newWorld(t)
	person := "nodevice-" + uuid.NewString()[:8]
	cred, blockID := w.s.IssuedBound(t, w.issuer, person)
	presented := w.s.Requested(t, w.issuer, w.relier, cred, blockID, person)
	must(t, w.s.Attempt(t, presented, person))
	w.s.Deliver(t, presented.TransferID)
	delivery := w.s.Retrieve(t, w.relier, presented.TransferID)

	var receipt struct {
		Payload portable.PresentationReceiptPayload `json:"payload"`
	}
	must(t, json.Unmarshal(delivery.PresentationReceipt.Signed, &receipt))
	if receipt.Payload.DeviceBinding != nil {
		t.Fatalf("a presentation with no device carries a binding: %+v", *receipt.Payload.DeviceBinding)
	}
}

// rebuildBinding is the relier's side: the digest, recomputed from the fields
// the receipt itself carries.
func rebuildBinding(t *testing.T, p portable.PresentationReceiptPayload) string {
	t.Helper()
	encoded, err := canonjson.Marshal(map[string]any{
		"ctx":                     transfer.BindingContext,
		"presentation_id":         p.PresentationID,
		"audience_institution_id": p.AudienceInstitutionID,
		"purpose_code":            p.PurposeCode,
		"credential_digest":       p.CredentialDigest,
		"rp_nonce_digest":         p.RPNonceDigest,
		"requested_claims":        p.DisclosedClaims,
	})
	must(t, err)
	sum := sha256.Sum256(encoded)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
