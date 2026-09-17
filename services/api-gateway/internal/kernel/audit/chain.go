// Package audit computes the per-tenant, tamper-evident audit chain.
//
// Each record's hash covers the previous record's hash, its own sequence
// number, and a canonical encoding of its fields. Changing or removing any
// record breaks every hash after it, so tampering is detectable by anyone
// holding the rows.
//
// The chain covers the *HMAC* of the payload rather than the payload itself.
// That has two consequences worth stating plainly: the audit trail stores no
// personal data, and verification needs only the rows, not the HMAC key. The
// key is required to prove what a payload was, not to prove the chain is intact
// (docs/phase-1/11-events-audit-data-model-cache.md §32).
//
// What this does not defend against: an operator who can rewrite rows *and*
// recompute every subsequent hash before anyone reads them. Signed checkpoints
// exported to the owning institution close that gap, and are what make an
// after-the-fact rewrite detectable.
package audit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sort"
	"time"
)

// HashSize is the length of a chain hash in bytes.
const HashSize = sha256.Size

// genesis is the prev_hash of the first record in a tenant's chain. A fixed,
// domain-separated value rather than zeroes, so a chain cannot be confused with
// one from another system.
var genesis = sha256.Sum256([]byte("ukyc/audit-chain/v1/genesis"))

// Genesis returns the starting hash for a new tenant chain.
func Genesis() []byte {
	out := make([]byte, HashSize)
	copy(out, genesis[:])
	return out
}

// Outcome classifies what happened.
type Outcome string

const (
	OutcomeSuccess Outcome = "SUCCESS"
	OutcomeDenied  Outcome = "DENIED"
	OutcomeFailed  Outcome = "FAILED"
)

// Valid reports whether the outcome is one the schema accepts.
func (o Outcome) Valid() bool {
	switch o {
	case OutcomeSuccess, OutcomeDenied, OutcomeFailed:
		return true
	}
	return false
}

// Record is one audit entry, before its chain fields are computed.
type Record struct {
	TenantID   string
	AuditID    string
	EventID    string // empty when the record has no domain event
	AuditType  string
	ActorType  string
	ActorID    string
	TargetType string
	TargetID   string
	Outcome    Outcome
	// ReasonCodes and ModelVersions are sets: the hash sorts them, and the
	// applier sorts them before insert, so the stored order and the hashed
	// order cannot disagree.
	ReasonCodes       []string
	PolicyVersion     string
	ModelVersions     []string
	ThresholdsVersion string
	RequestID         string
	CorrelationID     string
	// PayloadHMAC is the keyed digest of the record's payload, produced by
	// HMACPayload. The payload itself is never persisted.
	PayloadHMAC     []byte
	AuditKeyVersion int
	OccurredAt      time.Time
}

// canonical renders a record deterministically for hashing.
//
// Length-prefixed fields rather than a delimiter or JSON: with a delimiter,
// two different records could encode identically by moving text across a field
// boundary, which would let one be swapped for the other without breaking the
// chain.
func (r Record) canonical(seq int64) []byte {
	var buf []byte

	writeBytes := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		buf = append(buf, n[:]...)
		buf = append(buf, b...)
	}
	writeString := func(s string) { writeBytes([]byte(s)) }

	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], uint64(seq))
	buf = append(buf, seqBytes[:]...)

	writeString(r.TenantID)
	writeString(r.AuditID)
	writeString(r.EventID)
	writeString(r.AuditType)
	writeString(r.ActorType)
	writeString(r.ActorID)
	writeString(r.TargetType)
	writeString(r.TargetID)
	writeString(string(r.Outcome))

	// Sets, not sequences: sorting keeps the hash independent of the order the
	// caller happened to build them in. Sorted again on insert, so a row whose
	// array was reordered in place still hashes to its stored value — a
	// reordering is a semantic no-op, unlike a changed element.
	writeSet := func(items []string) {
		sorted := append([]string(nil), items...)
		sort.Strings(sorted)
		var count [8]byte
		binary.BigEndian.PutUint64(count[:], uint64(len(sorted)))
		buf = append(buf, count[:]...)
		for _, s := range sorted {
			writeString(s)
		}
	}
	writeSet(r.ReasonCodes)

	writeString(r.PolicyVersion)
	writeSet(r.ModelVersions)
	writeString(r.ThresholdsVersion)
	writeString(r.RequestID)
	writeString(r.CorrelationID)
	writeBytes(r.PayloadHMAC)

	var keyVer [8]byte
	binary.BigEndian.PutUint64(keyVer[:], uint64(r.AuditKeyVersion))
	buf = append(buf, keyVer[:]...)

	// UTC nanoseconds: a wall-clock string would let the same instant encode
	// two ways depending on the location attached to the value.
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(r.OccurredAt.UTC().UnixNano()))
	buf = append(buf, ts[:]...)

	return buf
}

// ComputeHash returns the record hash for a record at seq, following prevHash.
func ComputeHash(prevHash []byte, seq int64, r Record) ([]byte, error) {
	if len(prevHash) != HashSize {
		return nil, fmt.Errorf("audit: prev hash is %d bytes, want %d", len(prevHash), HashSize)
	}
	if seq <= 0 {
		return nil, fmt.Errorf("audit: sequence must be positive, got %d", seq)
	}
	if !r.Outcome.Valid() {
		return nil, fmt.Errorf("audit: outcome %q is not SUCCESS, DENIED or FAILED", r.Outcome)
	}
	if len(r.PayloadHMAC) == 0 {
		return nil, fmt.Errorf("audit: payload HMAC is required")
	}
	if r.AuditKeyVersion <= 0 {
		return nil, fmt.Errorf("audit: audit key version must be positive")
	}
	if r.AuditType == "" || r.ActorType == "" || r.ActorID == "" {
		return nil, fmt.Errorf("audit: audit type and actor are required")
	}

	h := sha256.New()
	h.Write([]byte("ukyc/audit-record/v1"))
	h.Write(prevHash)
	h.Write(r.canonical(seq))
	return h.Sum(nil), nil
}

// Link is one link of a chain as read back from storage.
type Link struct {
	Seq        int64
	Record     Record
	PrevHash   []byte
	RecordHash []byte
}

// VerifyChain recomputes a run of links and reports the first that does not
// match. Links must be ordered by sequence.
//
// startHash is the expected prev_hash of the first link: Genesis() when
// verifying from the beginning, or a previously trusted record hash when
// verifying a later segment against an exported checkpoint.
func VerifyChain(startHash []byte, links []Link) error {
	prev := startHash

	for i, l := range links {
		if len(l.PrevHash) != HashSize || !hmac.Equal(l.PrevHash, prev) {
			return fmt.Errorf(
				"audit: chain broken at seq %d: stored previous hash does not match the record before it "+
					"(a record was altered, removed or inserted)", l.Seq)
		}

		want, err := ComputeHash(prev, l.Seq, l.Record)
		if err != nil {
			return fmt.Errorf("audit: cannot verify seq %d: %w", l.Seq, err)
		}
		if !hmac.Equal(want, l.RecordHash) {
			return fmt.Errorf(
				"audit: record at seq %d was altered: its contents no longer hash to the stored value", l.Seq)
		}

		if i > 0 && l.Seq != links[i-1].Seq+1 {
			return fmt.Errorf("audit: sequence gap between %d and %d: a record is missing",
				links[i-1].Seq, l.Seq)
		}

		prev = l.RecordHash
	}
	return nil
}
