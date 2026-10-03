package agent_test

import (
	"encoding/base64"
	"testing"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

// P2.2: an encryption key is registered by its institution's admin key, because
// a KEM key cannot prove possession of itself the way a signing key does.

func encryptionKey(t *testing.T) string {
	t.Helper()
	pub, _, err := hpke.GenerateKey()
	must(t, err)
	text, err := hpke.MarshalPublicKey(pub)
	must(t, err)
	return text
}

func bindingPayload(t *testing.T) signing.HPKEKeyBindingPayload {
	t.Helper()
	return signing.HPKEKeyBindingPayload{
		RegistryID: registryID, InstitutionID: institution,
		KeyID: "bank-a.hpke_encryption.v1", Purpose: string(signing.PurposeHPKEEncryption),
		KEM: hpke.KEMName, PublicKey: encryptionKey(t), Environment: "dev",
		RegistryNonce: base64.RawURLEncoding.EncodeToString(make([]byte, 16)),
	}
}

// The admin key signs the binding, and the signature verifies under it.
func TestAnInstitutionAgentBindsItsEncryptionKey(t *testing.T) {
	f := newAgent(t, agent.ModeInstitution, 100, signing.PurposeInstitutionAdmin)
	admin := f.keys[signing.PurposeInstitutionAdmin]
	req := request(t, signing.CtxHPKEKeyBinding, signing.Header{Typ: signing.HeaderHPKEKeyBinding,
		IssuerInstitutionID: institution, KeyID: admin.KeyID(), Alg: signing.Ed25519}, bindingPayload(t))
	resp, err := f.agent.Sign(req)
	must(t, err)

	signed, _ := base64.RawURLEncoding.DecodeString(req.SigningObject)
	sig, _ := base64.RawURLEncoding.DecodeString(resp.Signature)
	if _, err := signing.Verify(admin.RegistryKey(), signing.CtxHPKEKeyBinding, signed, sig); err != nil {
		t.Fatalf("the binding signature does not verify: %v", err)
	}
}

// The binding is only as good as what it refuses to assert.
func TestAnEncryptionKeyBindingIsCheckedBeforeItIsSigned(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*signing.HPKEKeyBindingPayload)
	}{
		{"another institution", func(p *signing.HPKEKeyBindingPayload) { p.InstitutionID = "bank-b" }},
		{"another environment", func(p *signing.HPKEKeyBindingPayload) { p.Environment = "prod" }},
		{"a signing purpose", func(p *signing.HPKEKeyBindingPayload) {
			p.Purpose = string(signing.PurposeCredentialSigning)
		}},
		{"another kem", func(p *signing.HPKEKeyBindingPayload) { p.KEM = "DHKEM(P-256, HKDF-SHA256)" }},
		{"a key that is not an X25519 public key", func(p *signing.HPKEKeyBindingPayload) {
			p.PublicKey = base64.RawURLEncoding.EncodeToString([]byte("too short"))
		}},
		{"no registry nonce", func(p *signing.HPKEKeyBindingPayload) { p.RegistryNonce = "" }},
		{"a key id that is not one", func(p *signing.HPKEKeyBindingPayload) { p.KeyID = "not a key id!" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAgent(t, agent.ModeInstitution, 100, signing.PurposeInstitutionAdmin)
			admin := f.keys[signing.PurposeInstitutionAdmin]
			payload := bindingPayload(t)
			tc.mutate(&payload)
			req := request(t, signing.CtxHPKEKeyBinding, signing.Header{Typ: signing.HeaderHPKEKeyBinding,
				IssuerInstitutionID: institution, KeyID: admin.KeyID(), Alg: signing.Ed25519}, payload)
			refused(t, f, req, "PAYLOAD_SCHEMA_INVALID")
		})
	}
}

// An Ed25519 public key is also 32 bytes, and every 32-byte string is a valid
// X25519 public key, so nothing in the encoding distinguishes them. The agent
// cannot refuse one here, and this test records that rather than leaving a
// future reader to assume the check exists.
//
// The control that matters is not "is this the right kind of key" but "is this
// key already something else": one public key serving two algorithms is the
// cross-protocol mistake the purpose table exists to prevent. That check needs
// the registry, which knows every key an institution has registered, so it
// lives there and not in a payload schema.
func TestAnEd25519KeyCannotBeDistinguishedHere(t *testing.T) {
	f := newAgent(t, agent.ModeInstitution, 100, signing.PurposeInstitutionAdmin)
	admin := f.keys[signing.PurposeInstitutionAdmin]
	payload := bindingPayload(t)
	payload.PublicKey = base64.RawURLEncoding.EncodeToString(key(t, "ed/v1", signing.PurposeCredentialSigning).PublicKey())
	req := request(t, signing.CtxHPKEKeyBinding, signing.Header{Typ: signing.HeaderHPKEKeyBinding,
		IssuerInstitutionID: institution, KeyID: admin.KeyID(), Alg: signing.Ed25519}, payload)
	if _, err := f.agent.Sign(req); err != nil {
		t.Fatalf("the agent refused a 32-byte key it has no way to classify: %v", err)
	}
}

// Only the admin key may say which encryption key is the institution's. A
// credential key saying so would let a compromised issuing key redirect every
// future delivery to an attacker's key.
func TestOnlyTheAdminKeyBindsAnEncryptionKey(t *testing.T) {
	f := newAgent(t, agent.ModeInstitution, 100, signing.PurposeInstitutionAdmin, signing.PurposeCredentialSigning)
	cred := f.keys[signing.PurposeCredentialSigning]
	req := request(t, signing.CtxHPKEKeyBinding, signing.Header{Typ: signing.HeaderHPKEKeyBinding,
		IssuerInstitutionID: institution, KeyID: cred.KeyID(), Alg: signing.Ed25519}, bindingPayload(t))
	refused(t, f, req, "KEY_NOT_HELD")
}

// The platform's own agent does not speak for an institution's keys.
func TestATrustAgentDoesNotBindAnEncryptionKey(t *testing.T) {
	f := newAgent(t, agent.ModeTrust, 100, signing.PurposeRegistryOps)
	ops := f.keys[signing.PurposeRegistryOps]
	req := request(t, signing.CtxHPKEKeyBinding, signing.Header{Typ: signing.HeaderHPKEKeyBinding,
		KeyID: ops.KeyID(), Alg: signing.Ed25519}, bindingPayload(t))
	refused(t, f, req, "CONTEXT_NOT_SIGNED_HERE")
}
