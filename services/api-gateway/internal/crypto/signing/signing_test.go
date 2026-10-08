package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
)

// The Ed25519 vectors from RFC 8032 §7.1, extracted verbatim from the RFC text.
// Embedded so this package reads nothing from disk at run time.
//
//go:embed testdata/rfc8032-ed25519.json
var rfc8032 []byte

type vector struct {
	Name      string `json:"name"`
	Secret    string `json:"secret"`
	Public    string `json:"public"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
}

func TestRFC8032Vectors(t *testing.T) {
	var vectors []vector
	if err := json.Unmarshal(rfc8032, &vectors); err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	if len(vectors) != 5 {
		t.Fatalf("%d vectors, want the 5 in RFC 8032 §7.1", len(vectors))
	}

	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			seed := decodeHex(t, v.Secret)
			wantPublic := decodeHex(t, v.Public)
			message := decodeHex(t, v.Message)
			wantSignature := decodeHex(t, v.Signature)

			private := ed25519.NewKeyFromSeed(seed)
			public := private.Public().(ed25519.PublicKey)
			if !bytes.Equal(public, wantPublic) {
				t.Fatalf("derived public key %x, want %x", public, wantPublic)
			}

			// Ed25519 is deterministic: the same key and message always give
			// the same signature, which is why a vector can pin it at all.
			got := ed25519.Sign(private, message)
			if !bytes.Equal(got, wantSignature) {
				t.Fatalf("signature %x, want %x", got, wantSignature)
			}
			if !ed25519.Verify(public, message, wantSignature) {
				t.Fatal("the published signature does not verify")
			}

			// And a single altered bit must break it.
			tampered := append([]byte(nil), message...)
			if len(tampered) == 0 {
				tampered = []byte{0}
			} else {
				tampered[0] ^= 0x01
			}
			if ed25519.Verify(public, tampered, wantSignature) {
				t.Fatal("the signature verified over an altered message")
			}
		})
	}
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode %q: %v", s, err)
	}
	return b
}

// ---------------------------------------------------------------- signing object

func newSigner(t *testing.T, keyID string, purpose Purpose) *LocalSigner {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	s, err := NewLocalSigner(keyID, purpose, private)
	if err != nil {
		t.Fatalf("NewLocalSigner: %v", err)
	}
	return s
}

func credentialPayload() map[string]any {
	return map[string]any{
		"credential_id": "cred_01J9F8M2K3P4Q5R6S7T8V9W0XY",
		"subject_ref":   "blk_01J9F8M2K3P4Q5R6S7T8V9W0XZ",
		"issued_at":     "2026-09-16T10:00:00Z",
		"claims": []any{
			map[string]any{"name": "identity_verified", "assurance": "HIGH"},
		},
	}
}

func TestSignAndVerifyRoundTrip(t *testing.T) {
	signer := newSigner(t, "key_01", PurposeCredentialSigning)
	hdr := Header{Typ: "PortableCredential", IssuerInstitutionID: "inst_01"}

	sig, err := Sign(signer, CtxCredential, hdr, credentialPayload())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	obj, err := Verify(signer.RegistryKey(), CtxCredential, sig.SignedBytes, sig.Bytes)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if obj.Ctx != CtxCredential {
		t.Fatalf("context is %q", obj.Ctx)
	}
	if obj.Hdr.KeyID != "key_01" || obj.Hdr.Alg != Ed25519 {
		t.Fatalf("header is %+v", obj.Hdr)
	}
	if obj.Hdr.IssuerInstitutionID != "inst_01" {
		t.Fatalf("issuer is %q", obj.Hdr.IssuerInstitutionID)
	}
}

func TestSignedBytesAreCanonicalAndContainTheHeader(t *testing.T) {
	signer := newSigner(t, "key_01", PurposeCredentialSigning)
	sig, err := Sign(signer, CtxCredential,
		Header{Typ: "PortableCredential", IssuerInstitutionID: "inst_01"}, credentialPayload())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	ok, err := canonjson.IsCanonical(sig.SignedBytes)
	if err != nil {
		t.Fatalf("IsCanonical: %v", err)
	}
	if !ok {
		t.Fatalf("the signed bytes are not canonical: %s", sig.SignedBytes)
	}

	// The header must be inside the signed bytes, or key_id and issuer could be
	// swapped after signing.
	for _, needle := range []string{`"ctx":"ukyc/credential/v1"`, `"key_id":"key_01"`,
		`"issuer_institution_id":"inst_01"`, `"alg":"Ed25519"`, `"typ":"PortableCredential"`} {
		if !strings.Contains(string(sig.SignedBytes), needle) {
			t.Errorf("signed bytes do not contain %s:\n%s", needle, sig.SignedBytes)
		}
	}

	// Top-level keys sort ctx, hdr, payload.
	if !strings.HasPrefix(string(sig.SignedBytes), `{"ctx":`) {
		t.Errorf("signed bytes do not start with ctx: %s", sig.SignedBytes)
	}
}

func TestASignatureForOneContextDoesNotVerifyUnderAnother(t *testing.T) {
	// The property domain separation exists for: a status list signature must
	// not be presentable as a credential.
	signer := newSigner(t, "key_01", PurposeStatusSigning)

	sig, err := Sign(signer, CtxStatusList, Header{Typ: "StatusList", IssuerInstitutionID: "inst_01"},
		map[string]any{"list_id": "sl_01", "encoded_list": "AAAA"})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	if _, err := Verify(signer.RegistryKey(), CtxCredential, sig.SignedBytes, sig.Bytes); err == nil {
		t.Fatal("a status-list signature verified as a credential")
	}

	// And it still verifies under its own context, so the rejection above is
	// the context check rather than a broken signature.
	if _, err := Verify(signer.RegistryKey(), CtxStatusList, sig.SignedBytes, sig.Bytes); err != nil {
		t.Fatalf("the signature does not verify under its own context: %v", err)
	}
}

func TestEditingTheHeaderBreaksTheSignature(t *testing.T) {
	signer := newSigner(t, "key_01", PurposeCredentialSigning)
	sig, err := Sign(signer, CtxCredential,
		Header{Typ: "PortableCredential", IssuerInstitutionID: "inst_01"}, credentialPayload())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	for name, edit := range map[string][2]string{
		"issuer swapped": {`"issuer_institution_id":"inst_01"`, `"issuer_institution_id":"inst_99"`},
		"key swapped":    {`"key_id":"key_01"`, `"key_id":"key_99"`},
		"type swapped":   {`"typ":"PortableCredential"`, `"typ":"StatusList00000"`},
	} {
		t.Run(name, func(t *testing.T) {
			edited := bytes.Replace(sig.SignedBytes, []byte(edit[0]), []byte(edit[1]), 1)
			if bytes.Equal(edited, sig.SignedBytes) {
				t.Fatalf("the edit %q did not apply", edit[0])
			}
			if _, err := Verify(signer.RegistryKey(), CtxCredential, edited, sig.Bytes); err == nil {
				t.Fatal("an edited header verified")
			}
		})
	}
}

func TestEditingThePayloadBreaksTheSignature(t *testing.T) {
	signer := newSigner(t, "key_01", PurposeCredentialSigning)
	sig, err := Sign(signer, CtxCredential,
		Header{Typ: "PortableCredential", IssuerInstitutionID: "inst_01"}, credentialPayload())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	edited := bytes.Replace(sig.SignedBytes, []byte(`"HIGH"`), []byte(`"LOWX"`), 1)
	if bytes.Equal(edited, sig.SignedBytes) {
		t.Fatal("the edit did not apply")
	}
	if _, err := Verify(signer.RegistryKey(), CtxCredential, edited, sig.Bytes); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v, want ErrBadSignature", err)
	}
}

func TestNonCanonicalBytesAreRejectedBeforeTheSignatureIsChecked(t *testing.T) {
	// A verifier that parses first and re-serialises could be handed one
	// encoding to check and another to act on.
	signer := newSigner(t, "key_01", PurposeCredentialSigning)
	sig, err := Sign(signer, CtxCredential,
		Header{Typ: "PortableCredential", IssuerInstitutionID: "inst_01"}, credentialPayload())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Same document, extra whitespace: parses identically, different bytes.
	spaced := append([]byte{' '}, sig.SignedBytes...)
	if _, err := Verify(signer.RegistryKey(), CtxCredential, spaced, sig.Bytes); !errors.Is(err, ErrNotCanonical) {
		t.Fatalf("got %v, want ErrNotCanonical", err)
	}
}

func TestAKeyMaySignOnlyItsPurposesContexts(t *testing.T) {
	// A key that could sign any context is a signing oracle: whoever can ask it
	// for a status list could ask it for a credential.
	signer := newSigner(t, "key_01", PurposeStatusSigning)

	if _, err := Sign(signer, CtxCredential, Header{Typ: "PortableCredential"}, credentialPayload()); !errors.Is(err, ErrContextNotAllowed) {
		t.Fatalf("got %v, want ErrContextNotAllowed", err)
	}
}

func TestVerifyRejectsAKeyWhoseRegistryPurposeDoesNotAllowTheContext(t *testing.T) {
	// The signer enforced its own purpose, so construct the mismatch directly:
	// a signature made by a credential key, verified against a registry record
	// that says the key is for status lists.
	signer := newSigner(t, "key_01", PurposeCredentialSigning)
	sig, err := Sign(signer, CtxCredential,
		Header{Typ: "PortableCredential", IssuerInstitutionID: "inst_01"}, credentialPayload())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	misrecorded := signer.RegistryKey()
	misrecorded.Purpose = PurposeStatusSigning

	if _, err := Verify(misrecorded, CtxCredential, sig.SignedBytes, sig.Bytes); !errors.Is(err, ErrContextNotAllowed) {
		t.Fatalf("got %v, want ErrContextNotAllowed", err)
	}
}

func TestVerifyTakesTheAlgorithmFromTheRegistryNotTheArtefact(t *testing.T) {
	// Algorithm substitution: an artefact claiming an algorithm the verifier
	// would treat differently must be rejected on the registry's word.
	signer := newSigner(t, "key_01", PurposeCredentialSigning)
	sig, err := Sign(signer, CtxCredential,
		Header{Typ: "PortableCredential", IssuerInstitutionID: "inst_01"}, credentialPayload())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// The artefact says something else. Editing it also breaks the signature,
	// so the test asserts the algorithm check fires first.
	edited := bytes.Replace(sig.SignedBytes, []byte(`"alg":"Ed25519"`), []byte(`"alg":"ES256XX"`), 1)
	if bytes.Equal(edited, sig.SignedBytes) {
		t.Fatal("the edit did not apply")
	}
	if _, err := Verify(signer.RegistryKey(), CtxCredential, edited, sig.Bytes); !errors.Is(err, ErrAlgorithmMismatch) {
		t.Fatalf("got %v, want ErrAlgorithmMismatch", err)
	}

	// And a registry record naming an algorithm outside the allowlist is
	// refused rather than attempted.
	offAllowlist := signer.RegistryKey()
	offAllowlist.Algorithm = "RSA-PSS"
	if _, err := Verify(offAllowlist, CtxCredential, sig.SignedBytes, sig.Bytes); err == nil {
		t.Fatal("a key with an algorithm outside the allowlist was accepted")
	}
}

func TestAnotherKeysSignatureDoesNotVerify(t *testing.T) {
	a := newSigner(t, "key_01", PurposeCredentialSigning)
	b := newSigner(t, "key_02", PurposeCredentialSigning)

	sig, err := Sign(a, CtxCredential, Header{Typ: "PortableCredential", IssuerInstitutionID: "inst_01"}, credentialPayload())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Verified against B's record: the key id inside the signed bytes is A's,
	// so this is caught before the signature is even checked.
	if _, err := Verify(b.RegistryKey(), CtxCredential, sig.SignedBytes, sig.Bytes); err == nil {
		t.Fatal("a signature verified against a different key's registry record")
	}

	// And with B's public key substituted under A's key id, the signature fails.
	forged := a.RegistryKey()
	forged.Public = b.PublicKey()
	if _, err := Verify(forged, CtxCredential, sig.SignedBytes, sig.Bytes); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v, want ErrBadSignature", err)
	}
}

func TestSignatureDigestIsOverTheSignedBytes(t *testing.T) {
	// Transparency receipts attest to this digest, so it must be the digest of
	// what was signed, not of a re-serialisation.
	signer := newSigner(t, "key_01", PurposeCredentialSigning)
	sig, err := Sign(signer, CtxCredential,
		Header{Typ: "PortableCredential", IssuerInstitutionID: "inst_01"}, credentialPayload())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	want := sha256.Sum256(sig.SignedBytes)
	if sig.Digest() != want {
		t.Fatal("the digest is not over the signed bytes")
	}
}

func TestSigningIsDeterministic(t *testing.T) {
	// Ed25519 has no per-signature nonce to get wrong, and the canonical form
	// has no ordering freedom, so signing the same thing twice must agree.
	signer := newSigner(t, "key_01", PurposeCredentialSigning)
	hdr := Header{Typ: "PortableCredential", IssuerInstitutionID: "inst_01"}

	a, err := Sign(signer, CtxCredential, hdr, credentialPayload())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	b, err := Sign(signer, CtxCredential, hdr, credentialPayload())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !bytes.Equal(a.SignedBytes, b.SignedBytes) || !bytes.Equal(a.Bytes, b.Bytes) {
		t.Fatal("signing the same artefact twice produced different results")
	}
}

func TestTheSignerSuppliesTheKeyIDAndAlgorithm(t *testing.T) {
	// A caller must not be able to label a signature with someone else's key.
	signer := newSigner(t, "key_real", PurposeCredentialSigning)

	sig, err := Sign(signer, CtxCredential,
		Header{Typ: "PortableCredential", KeyID: "key_claimed", Alg: "RSA-PSS"}, credentialPayload())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !strings.Contains(string(sig.SignedBytes), `"key_id":"key_real"`) {
		t.Fatalf("the caller's key id survived into the signed bytes: %s", sig.SignedBytes)
	}
	if strings.Contains(string(sig.SignedBytes), "RSA-PSS") {
		t.Fatalf("the caller's algorithm survived into the signed bytes: %s", sig.SignedBytes)
	}
}

func TestBuildRejectsIncompleteInput(t *testing.T) {
	good := Header{Typ: "PortableCredential", KeyID: "key_01", Alg: Ed25519}

	cases := map[string]struct {
		ctx     Context
		hdr     Header
		payload any
	}{
		"no context":       {"", good, credentialPayload()},
		"no type":          {CtxCredential, Header{KeyID: "key_01", Alg: Ed25519}, credentialPayload()},
		"no key id":        {CtxCredential, Header{Typ: "X", Alg: Ed25519}, credentialPayload()},
		"no alg":           {CtxCredential, Header{Typ: "X", KeyID: "key_01"}, credentialPayload()},
		"no payload":       {CtxCredential, good, nil},
		"float in payload": {CtxCredential, good, map[string]any{"score": 0.87}},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Build(tc.ctx, tc.hdr, tc.payload); err == nil {
				t.Fatalf("Build accepted input with %s", name)
			}
		})
	}
}

func TestVerifyRejectsMalformedInput(t *testing.T) {
	signer := newSigner(t, "key_01", PurposeCredentialSigning)
	sig, err := Sign(signer, CtxCredential,
		Header{Typ: "PortableCredential", IssuerInstitutionID: "inst_01"}, credentialPayload())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	key := signer.RegistryKey()

	if _, err := Verify(key, CtxCredential, nil, sig.Bytes); err == nil {
		t.Error("Verify accepted empty signed bytes")
	}
	if _, err := Verify(key, CtxCredential, sig.SignedBytes, nil); err == nil {
		t.Error("Verify accepted an empty signature")
	}
	if _, err := Verify(key, CtxCredential, sig.SignedBytes, sig.Bytes[:32]); err == nil {
		t.Error("Verify accepted a truncated signature")
	}

	short := key
	short.Public = key.Public[:16]
	if _, err := Verify(short, CtxCredential, sig.SignedBytes, sig.Bytes); err == nil {
		t.Error("Verify accepted a truncated public key")
	}
}

func TestNewLocalSignerRejectsUnusableKeys(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	if _, err := NewLocalSigner("", PurposeCredentialSigning, private); err == nil {
		t.Error("accepted an empty key id")
	}
	if _, err := NewLocalSigner("key_01", "made_up_purpose", private); err == nil {
		t.Error("accepted an unknown purpose")
	}
	if _, err := NewLocalSigner("key_01", PurposeCredentialSigning, private[:16]); err == nil {
		t.Error("accepted a truncated private key")
	}
}

// ---------------------------------------------------------------- context table

func TestEveryContextHasExactlyOnePurpose(t *testing.T) {
	// "Who could have produced this signature" is only answerable if each
	// context has one signer purpose.
	owners := map[Context][]Purpose{}
	for _, p := range Purposes() {
		for _, c := range p.Contexts() {
			owners[c] = append(owners[c], p)
		}
	}
	for c, ps := range owners {
		if len(ps) != 1 {
			t.Errorf("context %s can be signed by %v; exactly one purpose must own it", c, ps)
		}
	}

	for _, c := range Contexts() {
		if _, ok := PurposeFor(c); !ok {
			t.Errorf("context %s has no purpose", c)
		}
	}
}

func TestPlatformKeysCannotSignCredentialsOrStatusLists(t *testing.T) {
	// The separation the whole trust story rests on: a compromised trust log
	// can mis-state what was logged, but cannot mint a credential that verifies
	// as an institution's.
	platform := []Purpose{PurposeRegistryOps, PurposeTrustLog, PurposePresentationBinding, PurposeTrustRoot,
		PurposeWebhookSigning}
	institution := []Context{CtxCredential, CtxStatusList}

	for _, p := range platform {
		for _, c := range institution {
			if p.Allows(c) {
				t.Errorf("platform purpose %s may sign %s", p, c)
			}
		}
	}
}

func TestEveryDeclaredContextIsReachableAndKnown(t *testing.T) {
	declared := []Context{
		CtxCredential, CtxStatusList, CtxKeyRegistrationPoP, CtxKeyContinuity, CtxInstitutionCosign,
		CtxRegistryEntry, CtxRegistryCheckpoint, CtxAuditCheckpoint, CtxIssuanceReceipt,
		CtxPresentationReceipt, CtxRootCertification, CtxSourceDocument, CtxProviderResponse,
		CtxWebhookNotification, CtxSigningApproval, CtxHPKEKeyBinding, CtxReleaseAuthorization, CtxReuseReceipt,
		CtxVerificationAttestation, CtxChangeReceipt,
	}
	known := map[Context]bool{}
	for _, c := range Contexts() {
		known[c] = true
	}
	for _, c := range declared {
		if !known[c] {
			t.Errorf("context %s is declared but no purpose may sign it", c)
		}
	}
	if len(declared) != len(Contexts()) {
		t.Errorf("%d contexts declared, %d in the purpose table", len(declared), len(Contexts()))
	}
}

func TestUnknownPurposeAllowsNothing(t *testing.T) {
	var unknown Purpose = "made_up"
	if unknown.Known() {
		t.Fatal("an undeclared purpose reported as known")
	}
	for _, c := range Contexts() {
		if unknown.Allows(c) {
			t.Errorf("an undeclared purpose was allowed to sign %s", c)
		}
	}
}

func TestOnlyEd25519IsAllowed(t *testing.T) {
	if !Ed25519.Allowed() {
		t.Error("Ed25519 is not in the allowlist")
	}
	for _, a := range []Algorithm{"", "ES256", "RSA-PSS", "ed25519", "Ed448"} {
		if a.Allowed() {
			t.Errorf("algorithm %q is in the allowlist; Phase 1 allows only Ed25519", a)
		}
	}
}

// An encryption key is a KEM key: it makes no signatures. The table says so by
// listing no contexts for it, so this holds without anybody maintaining a
// denylist — and it must keep holding as contexts are added.
func TestAnEncryptionKeySignsNothing(t *testing.T) {
	if !PurposeHPKEEncryption.Known() {
		t.Fatal("hpke_encryption must be a known purpose; the registry stores it")
	}
	if got := PurposeHPKEEncryption.Contexts(); len(got) != 0 {
		t.Fatalf("hpke_encryption may sign %v; it may sign nothing", got)
	}
	for _, c := range Contexts() {
		if PurposeHPKEEncryption.Allows(c) {
			t.Errorf("an encryption key was allowed to sign %s", c)
		}
	}
}

// The binding is an admin act, because the key it describes cannot speak for
// itself.
func TestAnEncryptionKeyBindingIsSignedByTheAdminKey(t *testing.T) {
	p, ok := PurposeFor(CtxHPKEKeyBinding)
	if !ok {
		t.Fatal("the hpke key binding has no signing purpose")
	}
	if p != PurposeInstitutionAdmin {
		t.Fatalf("the hpke key binding is signed by %s, want %s", p, PurposeInstitutionAdmin)
	}
	if PurposeHPKEEncryption.Allows(CtxHPKEKeyBinding) {
		t.Fatal("an encryption key signed its own binding, which is the thing it cannot do")
	}
}
