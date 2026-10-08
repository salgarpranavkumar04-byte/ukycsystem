package commit

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
)

func mustSalt(t *testing.T) []byte {
	t.Helper()
	s, err := NewSalt()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The constructions of §14.3, computed independently: a change to a tag, the
// separator or the order of the parts fails here.
func TestDocumentAndEvidenceCommitmentsAreTheDesignedConstruction(t *testing.T) {
	salt := mustSalt(t)
	original := sha256.Sum256([]byte("the original document bytes"))
	got, err := Document(salt, original[:])
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(append(append([]byte("ukyc-doc-v1\x00"), salt...), original[:]...))
	if !bytes.Equal(got, want[:]) {
		t.Fatal("the document commitment is not SHA-256(tag ‖ 0x00 ‖ salt ‖ SHA-256(original))")
	}

	core := EvidenceCore{EvidenceID: "ev-1", CheckType: "LIVENESS", Result: "PASS", ProviderClass: "STAND_IN",
		ModelID: "standin-liveness-0.1.0", ObservedAt: "2026-09-19T10:00:00Z"}
	got, err = Evidence(salt, core)
	if err != nil {
		t.Fatal(err)
	}
	jcs, err := canonjson.Marshal(core)
	if err != nil {
		t.Fatal(err)
	}
	want = sha256.Sum256(append(append([]byte("ukyc-evidence-v1\x00"), salt...), jcs...))
	if !bytes.Equal(got, want[:]) {
		t.Fatal("the evidence commitment is not SHA-256(tag ‖ 0x00 ‖ salt ‖ JCS(core))")
	}
}

// Salted, so two commitments to one document are unrelated; and refused when
// the input cannot mean what the construction says.
func TestArtefactCommitmentsAreSaltedAndStrict(t *testing.T) {
	original := sha256.Sum256([]byte("doc"))
	a, _ := Document(mustSalt(t), original[:])
	b, _ := Document(mustSalt(t), original[:])
	if bytes.Equal(a, b) {
		t.Fatal("two salts gave one document commitment")
	}
	if _, err := Document(mustSalt(t), []byte("not a digest")); err == nil {
		t.Error("a document committed to by something other than its SHA-256")
	}
	if _, err := Document(make([]byte, 8), original[:]); err == nil {
		t.Error("a short salt was accepted")
	}
	if _, err := Evidence(mustSalt(t), EvidenceCore{EvidenceID: "ev"}); err == nil {
		t.Error("an evidence commitment without its check and result")
	}
}
