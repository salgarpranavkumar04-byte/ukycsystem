package commit

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
)

// Commitments to what lies behind a credential (docs/phase-1/04 §14.3): the
// source documents and the evidence. They are not disclosed in Phase 1; the
// issuer keeps their salts for audit and disputes. Each kind has its own
// domain tag, so no commitment of one kind can be read as another.
const (
	documentDomain = "ukyc-doc-v1"
	evidenceDomain = "ukyc-evidence-v1"
)

func tagged(tag string, salt, content []byte) ([]byte, error) {
	if len(salt) != SaltSize {
		return nil, fmt.Errorf("commit: salt is %d bytes, want %d", len(salt), SaltSize)
	}
	h := sha256.New()
	h.Write([]byte(tag))
	h.Write([]byte{0x00})
	h.Write(salt)
	h.Write(content)
	return h.Sum(nil), nil
}

// Document commits to a source document by the SHA-256 of its original bytes:
//
//	SHA-256("ukyc-doc-v1" ‖ 0x00 ‖ salt ‖ SHA-256(original))
func Document(salt, originalDigest []byte) ([]byte, error) {
	if len(originalDigest) != sha256.Size {
		return nil, errors.New("commit: a document is committed to by the SHA-256 of its original bytes")
	}
	return tagged(documentDomain, salt, originalDigest)
}

// EvidenceCore is what an evidence commitment covers: which check, its
// result, and the provider and model behind it — never signals or scores.
type EvidenceCore struct {
	EvidenceID    string `json:"evidence_id"`
	CheckType     string `json:"check_type"`
	Result        string `json:"result"`
	ProviderClass string `json:"provider_class"`
	ModelID       string `json:"model_id"`
	ObservedAt    string `json:"observed_at"`
}

// Evidence commits to one evidence record's core:
//
//	SHA-256("ukyc-evidence-v1" ‖ 0x00 ‖ salt ‖ JCS(core))
func Evidence(salt []byte, core EvidenceCore) ([]byte, error) {
	if core.EvidenceID == "" || core.CheckType == "" || core.Result == "" {
		return nil, errors.New("commit: an evidence commitment names its evidence, check and result")
	}
	content, err := canonjson.Marshal(core)
	if err != nil {
		return nil, fmt.Errorf("commit: canonicalise evidence %s: %w", core.EvidenceID, err)
	}
	return tagged(evidenceDomain, salt, content)
}
