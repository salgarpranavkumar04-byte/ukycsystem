package ovd_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// fakeTrustList answers from a map, or fails as if the list were down.
type fakeTrustList struct {
	keys map[string]ovd.IssuerKey
	down bool
}

func (f fakeTrustList) IssuerKey(_ context.Context, keyID string) (ovd.IssuerKey, error) {
	if f.down {
		return ovd.IssuerKey{}, ovd.ErrTrustListUnavailable
	}
	k, ok := f.keys[keyID]
	if !ok {
		return ovd.IssuerKey{}, ovd.ErrIssuerUntrusted
	}
	return k, nil
}

// issuer is a document issuer the tests control.
type issuer struct {
	signer *signing.LocalSigner
	key    ovd.IssuerKey
}

func newIssuer(t *testing.T, keyID, env string) issuer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer, err := signing.NewLocalSigner(keyID, signing.PurposeDocumentIssuer, private)
	if err != nil {
		t.Fatalf("NewLocalSigner: %v", err)
	}
	return issuer{signer: signer, key: ovd.IssuerKey{
		KeyID: keyID, IssuerID: "issuer-" + keyID, Public: signer.PublicKey(), Environment: env,
	}}
}

func claims(expiresOn string) ovd.Claims {
	return ovd.Claims{
		DocumentType:   "DRIVING_LICENCE",
		SubjectToken:   "fx-test-subject",
		DocumentNumber: "DOC-TEST-9A7Q",
		IssuedOn:       time.Now().UTC().AddDate(-2, 0, 0).Format("2006-01-02"),
		ExpiresOn:      expiresOn,
	}
}

func (i issuer) sign(t *testing.T, c ovd.Claims) ovd.SourceDocument {
	t.Helper()
	sig, err := signing.Sign(i.signer, signing.CtxSourceDocument, signing.Header{Typ: "SourceDocument"}, c)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return ovd.SourceDocument{
		DocumentType: c.DocumentType, SignedBytes: sig.SignedBytes, Signature: sig.Bytes, KeyID: i.key.KeyID,
	}
}

func verifier(t *testing.T, trust ovd.TrustList, env string) *ovd.SourceDocumentVerifier {
	t.Helper()
	v, err := ovd.NewSourceDocumentVerifier(trust, env)
	if err != nil {
		t.Fatalf("NewSourceDocumentVerifier: %v", err)
	}
	return v
}

func future() string { return time.Now().UTC().AddDate(5, 0, 0).Format("2006-01-02") }

func TestAValidDocumentFromATrustedIssuerPasses(t *testing.T) {
	iss := newIssuer(t, "issuer-key-1", "dev")
	v := verifier(t, fakeTrustList{keys: map[string]ovd.IssuerKey{iss.key.KeyID: iss.key}}, "dev")

	got, err := v.Verify(context.Background(), iss.sign(t, claims(future())))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Result != verification.ResultPass {
		t.Fatalf("got %s %v, want PASS", got.Result, got.ReasonCodes)
	}
	if got.Claims.DocumentNumber != "DOC-TEST-9A7Q" || got.IssuerID != iss.key.IssuerID {
		t.Fatalf("claims or issuer not returned: %+v", got)
	}
}

func TestTheResultTableFromTheDesign(t *testing.T) {
	// §12.5, row by row.
	trusted := newIssuer(t, "issuer-key-1", "dev")
	stranger := newIssuer(t, "issuer-key-unknown", "dev")
	trust := fakeTrustList{keys: map[string]ovd.IssuerKey{trusted.key.KeyID: trusted.key}}

	tampered := trusted.sign(t, claims(future()))
	tampered.Signature = append([]byte(nil), tampered.Signature...)
	tampered.Signature[0] ^= 0x01

	edited := trusted.sign(t, claims(future()))
	edited.SignedBytes = []byte(string(edited.SignedBytes[:len(edited.SignedBytes)-3]) + "Z\"}")

	cases := []struct {
		name   string
		trust  ovd.TrustList
		doc    ovd.SourceDocument
		want   verification.Result
		reason string
	}{
		{"signature invalid", trust, tampered, verification.ResultFail, ovd.ReasonDocSigInvalid},
		{"document modified after signing", trust, edited, verification.ResultFail, ovd.ReasonDocSigInvalid},
		{"issuer not in the trust list", trust, stranger.sign(t, claims(future())), verification.ResultFail, ovd.ReasonDocIssuerUntrusted},
		{"trust list unavailable", fakeTrustList{down: true}, trusted.sign(t, claims(future())), verification.ResultUnknown, ovd.ReasonDocTrustListUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := verifier(t, tc.trust, "dev").Verify(context.Background(), tc.doc)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if got.Result != tc.want || len(got.ReasonCodes) != 1 || got.ReasonCodes[0] != tc.reason {
				t.Fatalf("got %s %v, want %s(%s)", got.Result, got.ReasonCodes, tc.want, tc.reason)
			}
		})
	}
}

func TestAnUnavailableTrustListIsNeverAFailure(t *testing.T) {
	// Our outage is not a finding about the customer's document. Recording it
	// as a FAIL would reject a genuine document because a database was slow.
	iss := newIssuer(t, "issuer-key-1", "dev")
	got, err := verifier(t, fakeTrustList{down: true}, "dev").Verify(context.Background(), iss.sign(t, claims(future())))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Result == verification.ResultFail {
		t.Fatal("an unavailable trust list produced a FAIL")
	}
}

func TestADevelopmentIssuerKeyIsNotTrustedOutsideDevelopment(t *testing.T) {
	// The stand-in issuer's seed is published in its source code. A dev key
	// verifying a document in production would let anyone forge one.
	iss := newIssuer(t, "issuer-key-1", "dev")
	trust := fakeTrustList{keys: map[string]ovd.IssuerKey{iss.key.KeyID: iss.key}}

	got, err := verifier(t, trust, "prod").Verify(context.Background(), iss.sign(t, claims(future())))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Result != verification.ResultFail || got.ReasonCodes[0] != ovd.ReasonDocIssuerUntrusted {
		t.Fatalf("a dev issuer key verified a document in prod: %s %v", got.Result, got.ReasonCodes)
	}
}

func TestACredentialSignatureCannotPassAsADocument(t *testing.T) {
	// The two namespaces are separate: a signature made for a credential, even
	// by a key the trust list happens to hold, must not verify a document.
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	credSigner, err := signing.NewLocalSigner("shared-key", signing.PurposeCredentialSigning, private)
	if err != nil {
		t.Fatalf("NewLocalSigner: %v", err)
	}
	sig, err := signing.Sign(credSigner, signing.CtxCredential, signing.Header{Typ: "PortableCredential"}, claims(future()))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	doc := ovd.SourceDocument{DocumentType: "DRIVING_LICENCE", SignedBytes: sig.SignedBytes, Signature: sig.Bytes, KeyID: "shared-key"}

	trust := fakeTrustList{keys: map[string]ovd.IssuerKey{"shared-key": {
		KeyID: "shared-key", IssuerID: "confused", Public: credSigner.PublicKey(), Environment: "dev",
	}}}
	got, err := verifier(t, trust, "dev").Verify(context.Background(), doc)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Result != verification.ResultFail {
		t.Fatalf("a credential signature verified as a source document: %s", got.Result)
	}
}

func TestParseClaimsIsStrict(t *testing.T) {
	iss := newIssuer(t, "issuer-key-1", "dev")
	good := iss.sign(t, claims(future()))

	if _, err := ovd.ParseClaims(good); err != nil {
		t.Fatalf("a valid document did not parse: %v", err)
	}

	for name, bytes := range map[string][]byte{
		"not JSON":       []byte("not json"),
		"duplicate keys": []byte(`{"ctx":"a","ctx":"b"}`),
		"non-canonical":  append([]byte(" "), good.SignedBytes...),
	} {
		t.Run(name, func(t *testing.T) {
			doc := good
			doc.SignedBytes = bytes
			if _, err := ovd.ParseClaims(doc); err == nil {
				t.Fatalf("ParseClaims accepted %s", name)
			}
		})
	}

	// An unknown field in the payload is refused, so a document cannot smuggle
	// a claim the schema does not recognise into the record.
	type extra struct {
		ovd.Claims
		Smuggled string `json:"smuggled"`
	}
	sig, err := signing.Sign(iss.signer, signing.CtxSourceDocument, signing.Header{Typ: "SourceDocument"},
		extra{Claims: claims(future()), Smuggled: "x"})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	doc := good
	doc.SignedBytes, doc.Signature = sig.SignedBytes, sig.Bytes
	if _, err := ovd.ParseClaims(doc); err == nil {
		t.Fatal("a payload with an unrecognised field was accepted")
	}
}

func TestClaimNamesCarryNoValues(t *testing.T) {
	names := claims(future()).Names()
	for _, n := range names {
		if n == "DOC-TEST-9A7Q" || n == "fx-test-subject" {
			t.Fatalf("claim names include a value: %v", names)
		}
	}
	if len(names) != 5 {
		t.Fatalf("got names %v", names)
	}
}

func TestNewSourceDocumentVerifierRejectsIncompleteConfiguration(t *testing.T) {
	if _, err := ovd.NewSourceDocumentVerifier(nil, "dev"); err == nil {
		t.Error("a verifier was built without a trust list")
	}
	if _, err := ovd.NewSourceDocumentVerifier(fakeTrustList{}, ""); err == nil {
		t.Error("a verifier was built without an environment")
	}
}
