// Package trust is the public-key trust registry (docs/phase-1/06-signatures-
// trust-registry-keys.md §21): one append-only, hash-chained log per trust
// domain, signed entry by entry with a registry_ops key and checkpointed, so
// that anyone holding an earlier checkpoint can detect a rewrite.
//
// Institutions, their keys, the platform's own online keys, issuance receipts
// and status-list publications are all entries in the one log. The tables
// derived from it (institutions, signing_keys) are projections.
package trust

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
)

// EntryType is what an entry records (§21.2).
type EntryType string

// Entry types. The set mirrors the registry_entries CHECK constraint.
const (
	EntryRootCertification            EntryType = "ROOT_CERTIFICATION"
	EntryInstitutionRegistered        EntryType = "INSTITUTION_REGISTERED"
	EntryInstitutionStatusChanged     EntryType = "INSTITUTION_STATUS_CHANGED"
	EntryInstitutionCapabilityChanged EntryType = "INSTITUTION_CAPABILITY_CHANGED"
	EntryKeyRegistered                EntryType = "KEY_REGISTERED"
	EntryKeyActivated                 EntryType = "KEY_ACTIVATED"
	EntryKeyRejected                  EntryType = "KEY_REJECTED"
	EntryKeyRetiring                  EntryType = "KEY_RETIRING"
	EntryKeyRetired                   EntryType = "KEY_RETIRED"
	EntryKeyRevoked                   EntryType = "KEY_REVOKED"
	EntryCredentialLogged             EntryType = "CREDENTIAL_LOGGED"
	EntryStatusListPublished          EntryType = "STATUS_LIST_PUBLISHED"
	EntryDocumentIssuerKeyChanged     EntryType = "DOCUMENT_ISSUER_KEY_CHANGED"
)

// EntryTypes lists every entry type.
func EntryTypes() []EntryType {
	return []EntryType{
		EntryRootCertification, EntryInstitutionRegistered, EntryInstitutionStatusChanged,
		EntryInstitutionCapabilityChanged, EntryKeyRegistered, EntryKeyActivated, EntryKeyRejected,
		EntryKeyRetiring, EntryKeyRetired, EntryKeyRevoked, EntryCredentialLogged,
		EntryStatusListPublished, EntryDocumentIssuerKeyChanged,
	}
}

// Valid reports whether t is a known entry type.
func (t EntryType) Valid() bool {
	for _, known := range EntryTypes() {
		if t == known {
			return true
		}
	}
	return false
}

var registryIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ValidRegistryID reports whether id names a trust domain.
func ValidRegistryID(id string) bool { return registryIDPattern.MatchString(id) }

// Entry is one appended, signed log entry.
type Entry struct {
	RegistryID string
	LogSeq     int64
	Type       EntryType
	// Body is the entry body as stored. Its JCS form hashes to BodyDigest.
	Body        json.RawMessage
	BodyDigest  []byte
	PrevHash    []byte
	EntryHash   []byte
	SignedBytes []byte
	Signature   []byte
	SignerKeyID string
	AppendedAt  time.Time
}

// Genesis is the previous-entry hash of a log's first entry.
func Genesis() []byte { return make([]byte, sha256.Size) }

// EntryHash computes entry_hash(n) = SHA-256(entry_hash(n-1) || u64be(log_seq)
// || entry_type || body_digest). The database computes the same and refuses
// an entry whose hash differs.
func EntryHash(prev []byte, logSeq int64, t EntryType, bodyDigest []byte) []byte {
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], uint64(logSeq))
	h := sha256.New()
	h.Write(prev)
	h.Write(seq[:])
	h.Write([]byte(t))
	h.Write(bodyDigest)
	return h.Sum(nil)
}

// canonicalBody returns the JCS form of a body and its digest. A body is a
// JSON object under the strict profile: no floats, no duplicate keys.
func canonicalBody(body any) ([]byte, []byte, error) {
	raw, err := canonjson.Marshal(body)
	if err != nil {
		return nil, nil, fmt.Errorf("trust: canonicalise entry body: %w", err)
	}
	if !bytes.HasPrefix(raw, []byte("{")) {
		return nil, nil, fmt.Errorf("trust: an entry body is a JSON object")
	}
	digest := sha256.Sum256(raw)
	return raw, digest[:], nil
}

// entryPayload is what the registry_ops key signs for an entry.
type entryPayload struct {
	RegistryID    string `json:"registry_id"`
	LogSeq        int64  `json:"log_seq"`
	PrevEntryHash string `json:"prev_entry_hash"`
	EntryType     string `json:"entry_type"`
	BodyDigest    string `json:"body_digest"`
}

func payloadOfEntry(e Entry) entryPayload {
	return entryPayload{
		RegistryID: e.RegistryID, LogSeq: e.LogSeq, PrevEntryHash: b64(e.PrevHash),
		EntryType: string(e.Type), BodyDigest: b64(e.BodyDigest),
	}
}

// Header types for the registry's signed objects.
const (
	headerEntry      = "RegistryEntry"
	headerCheckpoint = "RegistryCheckpoint"
)
