package trust_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/signingkey"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// P2.2: an institution registers the key its deliveries are sealed to.
//
// It is the one registered key that cannot speak for itself. A signing key
// proves possession by signing; an X25519 KEM key makes no signatures, so the
// institution's admin key asserts it instead.

// encryptionRecord builds a record for a new encryption key, and returns the
// record with the private half so a test can open what was sealed to it.
func (b *bank) encryptionRecord(t *testing.T, l *trust.Log, g *trust.Governance, version int) (trust.KeyRecord, string) {
	t.Helper()
	pub, priv, err := hpke.GenerateKey()
	must(t, err)
	pubText, err := hpke.MarshalPublicKey(pub)
	must(t, err)
	privText, err := hpke.MarshalPrivateKey(priv)
	must(t, err)
	return trust.KeyRecord{
		RegistryID: l.RegistryID(), InstitutionID: b.id.String(),
		KeyID:   fmt.Sprintf("%s.%s.v%d", b.id, signing.PurposeHPKEEncryption, version),
		Purpose: string(signing.PurposeHPKEEncryption), Alg: trust.AlgX25519, PublicKey: pubText,
		Environment: "dev", ValidUntil: time.Now().Add(180 * 24 * time.Hour).UTC().Format(time.RFC3339),
		RegistryNonce: nonceFor(t, g, b),
	}, privText
}

// encryptionRegistration signs a record the way an institution would: the admin
// co-signature over the entry, and the admin binding in place of a proof of
// possession.
func (b *bank) encryptionRegistration(t *testing.T, r trust.KeyRecord) trust.KeyRegistrationRequest {
	t.Helper()
	cosign, err := r.Cosign(b.admin.KeyID())
	must(t, err)
	binding, err := r.Binding(b.admin.KeyID())
	must(t, err)
	return trust.KeyRegistrationRequest{
		Record: r, AdminSignature: b.cosign(t, cosign), BindingSignature: b.cosign(t, binding),
		InstitutionID: b.id, Principal: "prin_bank-admin", CommandID: uuid.NewString(),
	}
}

// End to end: the key registers, activates, and a package sealed to what the
// registry hands out opens with the private half the institution kept.
func TestAnEncryptionKeyIsRegisteredAndSealsToItsHolder(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Receiving Bank")

	record, privText := b.encryptionRecord(t, l, g, 1)
	k, replayed, err := g.RegisterKey(ctx, b.encryptionRegistration(t, record))
	must(t, err)
	if replayed || k.State != signingkey.StateRegistered {
		t.Fatalf("after registration: %+v (replayed %v)", k, replayed)
	}
	activate(t, g, record.KeyID)

	row := e.key(t, l, record.KeyID)
	if row.State != signingkey.StateActive || row.Purpose != signing.PurposeHPKEEncryption {
		t.Fatalf("the activated key: %s %s", row.State, row.Purpose)
	}
	if _, err := row.Signing(); err == nil {
		t.Fatal("the registry handed an encryption key out as a verification key")
	}

	// What the registry holds is what a sender seals to.
	pub, err := row.Encryption()
	must(t, err)
	binding := hpke.Binding{PresentationID: "pres-1", AuthorizationID: "auth-1",
		DisclosedClaimNames: []string{"legal_name"}}
	pkg, err := hpke.Seal(b.id.String(), record.KeyID, pub, binding, []byte(`{"legal_name":"A. Holder"}`))
	must(t, err)

	priv, err := hpke.ParsePrivateKey(privText)
	must(t, err)
	out, err := hpke.Open(priv, pkg, b.id.String(), record.KeyID, binding)
	must(t, err)
	if string(out) != `{"legal_name":"A. Holder"}` {
		t.Fatalf("the institution could not read its own delivery: %q", out)
	}
}

// Each way of registering one wrongly is refused, and none of them appends.
func TestAnEncryptionKeyRegistrationIsRefusedWhenItIsNotOne(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, b *bank, r *trust.KeyRecord, req *trust.KeyRegistrationRequest)
	}{
		{"a proof of possession, which it cannot have",
			func(t *testing.T, b *bank, r *trust.KeyRecord, req *trust.KeyRegistrationRequest) {
				req.PoPSignature = []byte("anything at all")
			}},
		{"a continuity signature, which it cannot give",
			func(t *testing.T, b *bank, r *trust.KeyRecord, req *trust.KeyRegistrationRequest) {
				req.ContinuitySignature = []byte("anything at all")
			}},
		{"no binding at all",
			func(t *testing.T, b *bank, r *trust.KeyRecord, req *trust.KeyRegistrationRequest) {
				req.BindingSignature = nil
			}},
		{"a binding by a key that is not the admin key",
			func(t *testing.T, b *bank, r *trust.KeyRecord, req *trust.KeyRegistrationRequest) {
				other := key(t, "other.institution_admin.v9", signing.PurposeInstitutionAdmin)
				binding, err := r.Binding(b.admin.KeyID())
				must(t, err)
				sig, err := other.Sign(binding)
				must(t, err)
				req.BindingSignature = sig
			}},
		{"an Ed25519 algorithm on a key that cannot sign",
			func(t *testing.T, b *bank, r *trust.KeyRecord, req *trust.KeyRegistrationRequest) {
				r.Alg = string(signing.Ed25519)
				*req = b.encryptionRegistration(t, *r)
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			l, g := e.governance(t)
			b := activeBank(t, l, g, "Refusing Bank")
			before := e.entryCount(t, l)

			record, _ := b.encryptionRecord(t, l, g, 1)
			req := b.encryptionRegistration(t, record)
			tc.mutate(t, b, &record, &req)
			req.Record = record

			if _, _, err := g.RegisterKey(ctx, req); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
				t.Fatalf("got %v, want a precondition failure", err)
			}
			if after := e.entryCount(t, l); after != before {
				t.Fatalf("a refused registration appended %d entries", after-before)
			}
		})
	}
}

// Vouching is signing, and an encryption key cannot sign, so no encryption key
// can ever vouch for its successor. Replacing a working one is therefore always
// the emergency path — the delay is what puts a stolen admin key's redirection
// in the log before it takes effect.
func TestReplacingAnEncryptionKeyIsAlwaysTheEmergencyPath(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Rotating Receiver")

	first, _ := b.encryptionRecord(t, l, g, 1)
	_, _, err := g.RegisterKey(ctx, b.encryptionRegistration(t, first))
	must(t, err)
	activate(t, g, first.KeyID)
	if row := e.key(t, l, first.KeyID); row.EmergencyPath {
		t.Fatal("the institution's first encryption key was treated as a replacement")
	}

	second, _ := b.encryptionRecord(t, l, g, 2)
	second.PreviousKeyID = first.KeyID
	_, _, err = g.RegisterKey(ctx, b.encryptionRegistration(t, second))
	must(t, err)
	if row := e.key(t, l, second.KeyID); !row.EmergencyPath {
		t.Fatal("a replacement encryption key was admitted without the rotation delay")
	}
}
