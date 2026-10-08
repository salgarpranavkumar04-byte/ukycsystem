// Package snapshot is what a relying party's verifier knows of the trust
// registry (docs/phase-1/06-signatures-trust-registry-keys.md §21.5): plain
// values at a signed checkpoint, built by a snapshot provider that verified
// the registry's log against the pinned roots.
//
// It depends on nothing but the standard library, so the isolated verifier
// can take it as input and stay free of the domain and the database (01 §5.5,
// ADR-008). What it carries is the provider's word — the institutions and
// keys it projected, the platform keys it found root-certified — with two
// exceptions the verifier checks for itself: the checkpoint is signed, and
// the links prove it extends the last one the verifier accepted.
package snapshot

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"time"
)

// Checkpoint is a signed statement of the registry's head: the bytes the
// registry_ops key signed, and what they say.
type Checkpoint struct {
	RegistryID  string
	Seq         int64
	TreeSize    int64
	HeadHash    []byte
	IssuedAt    time.Time
	SignedBytes []byte
	Signature   []byte
	SignerKeyID string
}

// Link is one entry's header: what its hash commits to besides the hash
// before it.
type Link struct {
	LogSeq     int64
	EntryType  string
	BodyDigest []byte
}

// EntryHash is §21.2's entry hash:
//
//	SHA-256(prev ‖ u64be(log_seq) ‖ entry_type ‖ body_digest)
func EntryHash(prev []byte, logSeq int64, entryType string, bodyDigest []byte) []byte {
	h := sha256.New()
	h.Write(prev)
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], uint64(logSeq))
	h.Write(seq[:])
	h.Write([]byte(entryType))
	h.Write(bodyDigest)
	return h.Sum(nil)
}

// Extends reports whether links carry a chain from head fromHead, at
// fromSize entries, to head toHead at toSize: the links must be exactly the
// entries after fromSize, in order, and hash to toHead. A registry that
// rewrote any entry up to fromSize cannot produce such links.
func Extends(fromHead []byte, fromSize int64, links []Link, toHead []byte, toSize int64) bool {
	if toSize < fromSize || int64(len(links)) != toSize-fromSize {
		return false
	}
	head := fromHead
	for i, l := range links {
		if l.LogSeq != fromSize+int64(i)+1 {
			return false
		}
		head = EntryHash(head, l.LogSeq, l.EntryType, l.BodyDigest)
	}
	return bytes.Equal(head, toHead)
}

// Institution is an institution as the registry records it.
type Institution struct {
	ID    string
	State string
	// Capabilities are its can_issue changes, in log order: what it could do
	// is a question about a position, like everything a verifier asks.
	Capabilities []Capability
	// RevokedLogSeq is where it was revoked; 0 if it never was.
	RevokedLogSeq int64
}

// Capability is can_issue as it stood from a log position on.
type Capability struct {
	LogSeq   int64
	CanIssue bool
}

// CanIssueAt reports whether the institution could issue at a log position.
func (i Institution) CanIssueAt(seq int64) bool {
	can := false
	for _, c := range i.Capabilities {
		if c.LogSeq > seq {
			break
		}
		can = c.CanIssue
	}
	return can
}

// Key is an institution key and the log positions of its lifecycle; 0 means
// the key never reached that position.
type Key struct {
	KeyID                  string
	InstitutionID          string
	Purpose                string
	Alg                    string
	Environment            string
	Public                 []byte
	State                  string
	RevocationReason       string
	RegisteredLogSeq       int64
	ActivatedLogSeq        int64
	RetiringLogSeq         int64
	RevokedLogSeq          int64
	CompromisedSinceLogSeq int64
}

// PlatformKey is a root-certified platform key and where it may sign: log
// positions [FromSeq, UntilSeq), UntilSeq 0 meaning open.
type PlatformKey struct {
	KeyID    string
	Purpose  string
	Public   []byte
	FromSeq  int64
	UntilSeq int64
}

// ListAnchor is a status list version the registry anchored.
type ListAnchor struct {
	IssuerInstitutionID string
	ListID              string
	Version             int64
	LogSeq              int64
	Digest              []byte
	KeyID               string
}

// Snapshot is the registry at a signed checkpoint.
type Snapshot struct {
	Checkpoint Checkpoint
	// Links are the entries after Since, up to the checkpoint: the proof that
	// it extends the checkpoint the verifier accepted last, at tree size
	// Since. A first snapshot has Since 0 and the whole log.
	Since        int64
	Links        []Link
	Institutions map[string]Institution
	Keys         map[string]Key
	PlatformKeys []PlatformKey
	// Lists are every anchored version of each list, in log order, keyed by
	// ListKey.
	Lists map[string][]ListAnchor
	// DocumentIssuerKeys are the government keys that sign source documents,
	// by key id (ADR-027).
	DocumentIssuerKeys map[string]DocumentIssuerKey
}

// DocumentIssuerKey is a government document-issuer key and the log positions
// between which it was in the trust list; RevokedLogSeq 0 means it still is.
type DocumentIssuerKey struct {
	KeyID            string
	DocumentIssuerID string
	Environment      string
	Public           []byte
	FromLogSeq       int64
	RevokedLogSeq    int64
}

// DocumentIssuerKeyAt is the government key with this id, if the trust list
// held it at a log position.
func (s Snapshot) DocumentIssuerKeyAt(keyID string, atSeq int64) (DocumentIssuerKey, bool) {
	k, ok := s.DocumentIssuerKeys[keyID]
	if !ok || atSeq < k.FromLogSeq || (k.RevokedLogSeq != 0 && atSeq >= k.RevokedLogSeq) {
		return DocumentIssuerKey{}, false
	}
	return k, true
}

// ListKey keys Lists.
func ListKey(issuerInstitutionID, listID string) string { return issuerInstitutionID + "/" + listID }

// PlatformKeyAt is the root-certified platform key for a purpose, valid at a
// log position.
func (s Snapshot) PlatformKeyAt(purpose, keyID string, atSeq int64) ([]byte, bool) {
	for _, k := range s.PlatformKeys {
		if k.KeyID == keyID && k.Purpose == purpose && atSeq >= k.FromSeq && (k.UntilSeq == 0 || atSeq < k.UntilSeq) {
			return k.Public, true
		}
	}
	return nil, false
}
