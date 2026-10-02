package devicekey_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// softAuthenticator is a passkey in software: an ES256 key and enough of the
// CTAP2 encoding to produce responses a real relying party accepts.
//
// It exists because the happy path of an authentication mechanism cannot be
// left untested, and `go-webauthn` ships no test authenticator. Writing one is
// also what makes the *attacks* testable — a wrong origin, a counter that goes
// backwards, an authenticator that never checked the person — which is where
// the value is.
type softAuthenticator struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	credID []byte
	aaguid []byte
	count  uint32
	// verified is whether this authenticator claims to have checked the
	// person. A device that only proves possession sets it false.
	verified bool
}

func newAuthenticator(t *testing.T) *softAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatalf("read random: %v", err)
	}
	return &softAuthenticator{t: t, key: key, credID: credID, aaguid: make([]byte, 16), count: 1, verified: true}
}

// coseKey is the public key in the COSE_Key encoding WebAuthn expects.
func (s *softAuthenticator) coseKey() []byte {
	s.t.Helper()
	// PublicKey.Bytes is the uncompressed point: 0x04 || X || Y. Taking the
	// coordinates from it avoids the deprecated big.Int fields.
	point, err := s.key.PublicKey.Bytes()
	if err != nil {
		s.t.Fatalf("encode public key: %v", err)
	}
	if len(point) != 65 || point[0] != 4 {
		s.t.Fatalf("unexpected public key encoding (%d bytes)", len(point))
	}
	x, y := point[1:33], point[33:65]
	// 1: kty=EC2(2), 3: alg=ES256(-7), -1: crv=P-256(1), -2: x, -3: y
	key := map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y}
	encoded, err := cbor.Marshal(key)
	if err != nil {
		s.t.Fatalf("encode COSE key: %v", err)
	}
	return encoded
}

func (s *softAuthenticator) flags(attested bool) byte {
	var f byte = 0x01 // user present
	if s.verified {
		f |= 0x04 // user verified
	}
	if attested {
		f |= 0x40 // attested credential data included
	}
	return f
}

// authData is the authenticator data structure: the RP ID hash, flags, the
// counter, and — at registration — the new credential.
func (s *softAuthenticator) authData(rpID string, attested bool) []byte {
	hash := sha256.Sum256([]byte(rpID))
	out := append([]byte{}, hash[:]...)
	out = append(out, s.flags(attested))
	counter := make([]byte, 4)
	binary.BigEndian.PutUint32(counter, s.count)
	out = append(out, counter...)
	if attested {
		out = append(out, s.aaguid...)
		idLen := make([]byte, 2)
		binary.BigEndian.PutUint16(idLen, uint16(len(s.credID)))
		out = append(out, idLen...)
		out = append(out, s.credID...)
		out = append(out, s.coseKey()...)
	}
	return out
}

func clientData(typ, challenge, origin string) []byte {
	return []byte(`{"type":"` + typ + `","challenge":"` + challenge +
		`","origin":"` + origin + `","crossOrigin":false}`)
}

// register produces a registration response for the challenge in options.
func (s *softAuthenticator) register(options []byte, origin, rpID string) []byte {
	s.t.Helper()
	challenge := challengeOf(s.t, options)
	cd := clientData("webauthn.create", challenge, origin)
	attestation := map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": s.authData(rpID, true),
	}
	encoded, err := cbor.Marshal(attestation)
	if err != nil {
		s.t.Fatalf("encode attestation: %v", err)
	}
	body := map[string]any{
		"id":    b64(s.credID),
		"rawId": b64(s.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64(cd),
			"attestationObject": b64(encoded),
		},
	}
	return mustJSON(s.t, body)
}

// assert produces an assertion response, signing as a real authenticator does
// over the authenticator data and a hash of the client data.
// The user handle a real authenticator returns is the one it was registered
// against — here the credential lineage's own reference.
func (s *softAuthenticator) assert(options []byte, origin, rpID string, userHandle []byte) []byte {
	s.t.Helper()
	s.count++
	challenge := challengeOf(s.t, options)
	cd := clientData("webauthn.get", challenge, origin)
	authData := s.authData(rpID, false)

	hash := sha256.Sum256(cd)
	signed := append(append([]byte{}, authData...), hash[:]...)
	digest := sha256.Sum256(signed)
	r, sv, err := ecdsa.Sign(rand.Reader, s.key, digest[:])
	if err != nil {
		s.t.Fatalf("sign: %v", err)
	}
	body := map[string]any{
		"id":    b64(s.credID),
		"rawId": b64(s.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64(cd),
			"authenticatorData": b64(authData),
			"signature":         b64(derSignature(r, sv)),
			"userHandle":        b64(userHandle),
		},
	}
	return mustJSON(s.t, body)
}

// derSignature is the ASN.1 DER encoding WebAuthn expects for ES256.
func derSignature(r, s *big.Int) []byte {
	encode := func(v *big.Int) []byte {
		b := v.Bytes()
		if len(b) > 0 && b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		return append([]byte{0x02, byte(len(b))}, b...)
	}
	body := append(encode(r), encode(s)...)
	return append([]byte{0x30, byte(len(body))}, body...)
}

func challengeOf(t *testing.T, options []byte) string {
	t.Helper()
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &o); err != nil {
		t.Fatalf("decode options: %v", err)
	}
	if o.PublicKey.Challenge == "" {
		t.Fatalf("the options carry no challenge: %s", options)
	}
	return o.PublicKey.Challenge
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return b
}
