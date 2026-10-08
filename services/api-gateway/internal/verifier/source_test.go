package verifier_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"ukyc/services/api-gateway/internal/crypto/commit"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/portable"
	"ukyc/services/api-gateway/internal/snapshot"
	"ukyc/services/api-gateway/internal/verifier"
)

// The government half of a reuse check (ADR-027): the signature over the
// source document under a key the registry held, and the credential's
// commitment opening to exactly that document — each with the way it fails.
func TestARelierChecksTheGovernmentSignatureAndTheBindingItself(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gov, err := signing.NewLocalSigner("gov-key-1", signing.PurposeDocumentIssuer, priv)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signing.Sign(gov, signing.CtxSourceDocument, signing.Header{Typ: "SourceDocument"},
		map[string]string{"document_type": "PASSPORT", "document_number": "X1234567"})
	if err != nil {
		t.Fatal(err)
	}
	doc := verifier.SourceDocument{SignedBytes: sig.SignedBytes, Signature: sig.Bytes, KeyID: "gov-key-1"}

	snap := snapshot.Snapshot{DocumentIssuerKeys: map[string]snapshot.DocumentIssuerKey{
		"gov-key-1": {KeyID: "gov-key-1", DocumentIssuerID: "gov", Environment: "dev", Public: pub, FromLogSeq: 5, RevokedLogSeq: 50},
	}}
	v, err := verifier.New(verifier.Config{Environment: "dev"})
	if err != nil {
		t.Fatal(err)
	}

	if reason, ok := v.VerifySourceDocument(doc, snap, 10); !ok {
		t.Fatalf("a genuine document under a trusted key: %s", reason)
	}
	for name, c := range map[string]struct {
		doc  verifier.SourceDocument
		at   int64
		want string
	}{
		"before the key was trusted": {doc, 4, verifier.ReasonSourceKeyUnknown},
		"after it was withdrawn":     {doc, 50, verifier.ReasonSourceKeyUnknown},
		"an unknown key":             {verifier.SourceDocument{SignedBytes: doc.SignedBytes, Signature: doc.Signature, KeyID: "other"}, 10, verifier.ReasonSourceKeyUnknown},
		"altered bytes": {verifier.SourceDocument{SignedBytes: append(append([]byte{}, doc.SignedBytes[:len(doc.SignedBytes)-2]...), ' ', '}'),
			Signature: doc.Signature, KeyID: doc.KeyID}, 10, verifier.ReasonSourceSignatureInvalid},
	} {
		if reason, ok := v.VerifySourceDocument(c.doc, snap, c.at); ok || reason != c.want {
			t.Errorf("%s: %q %v, want %s", name, reason, ok, c.want)
		}
	}
	prod, _ := verifier.New(verifier.Config{Environment: "prod"})
	if reason, ok := prod.VerifySourceDocument(doc, snap, 10); ok || reason != verifier.ReasonSourceKeyEnvMismatch {
		t.Errorf("a dev government key verified a prod document: %q", reason)
	}

	// The binding: the credential commits to SHA-256 of exactly these bytes.
	salt, err := commit.NewSalt()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(doc.SignedBytes)
	c, err := commit.Document(salt, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	p := &portable.Payload{Schema: portable.SchemaV2, DocumentCommitments: []string{commit.EncodeDigest(c)},
		Provenance: portable.Provenance{CredentialSchemaVersion: portable.SchemaVersion}}
	opening := verifier.DocumentOpening{Salt: commit.EncodeSalt(salt)}
	if reason, ok := verifier.CheckDocumentCommitment(p, doc, opening); !ok {
		t.Fatalf("the credential does not bind the document it was issued on: %s", reason)
	}
	other := verifier.SourceDocument{SignedBytes: append([]byte("x"), doc.SignedBytes...), Signature: doc.Signature, KeyID: doc.KeyID}
	if _, ok := verifier.CheckDocumentCommitment(p, other, opening); ok {
		t.Error("the credential binds a document it was not issued on")
	}
	wrongSalt, _ := commit.NewSalt()
	if _, ok := verifier.CheckDocumentCommitment(p, doc, verifier.DocumentOpening{Salt: commit.EncodeSalt(wrongSalt)}); ok {
		t.Error("the commitment opened under another salt")
	}
	v1 := *p
	v1.Schema, v1.Provenance.CredentialSchemaVersion = portable.SchemaV1, portable.SchemaVersionV1
	if reason, ok := verifier.CheckDocumentCommitment(&v1, doc, opening); ok || reason != verifier.ReasonSourceNotCommitted {
		t.Errorf("a v1 credential's platform-keyed commitment was treated as checkable: %q", reason)
	}
}
