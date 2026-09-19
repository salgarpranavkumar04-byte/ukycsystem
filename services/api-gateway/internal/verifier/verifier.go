// Package verifier is the relying party's verifier (docs/phase-1/06-signatures-
// trust-registry-keys.md §20.4; 08 §25.2). It checks a PortableCredential from
// its bytes, a registry snapshot at a signed checkpoint, and status-list bytes
// — values, never a database or a domain service (01 §5.5, ADR-008) — and
// answers VALID, INVALID, SUSPECT or UNKNOWN with reasons.
//
// It keeps two things of its own between calls: the last checkpoint it
// accepted, so a registry rolled back or forked is refused, and the newest
// version of each status list it has seen, so a list rolled back is refused.
package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"golang.org/x/text/unicode/norm"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/portable"
	"ukyc/services/api-gateway/internal/snapshot"
)

// Verdict is an authenticity answer.
type Verdict string

// Verdicts (§20.4).
const (
	Valid   Verdict = "VALID"
	Invalid Verdict = "INVALID"
	Suspect Verdict = "SUSPECT"
	Unknown Verdict = "UNKNOWN"
)

// Reason codes (§20.4, §25.2).
const (
	ReasonNonCanonical           = "CRED_NON_CANONICAL"
	ReasonWrongContext           = "CRED_WRONG_CONTEXT"
	ReasonSchemaUnsupported      = "CRED_SCHEMA_UNSUPPORTED"
	ReasonEnvironmentMismatch    = "CRED_ENV_MISMATCH"
	ReasonSnapshotStale          = "TRUST_SNAPSHOT_STALE"
	ReasonSnapshotInvalid        = "TRUST_SNAPSHOT_INVALID"
	ReasonSnapshotRollback       = "TRUST_SNAPSHOT_ROLLBACK"
	ReasonIssuerNotTrusted       = "ISSUER_NOT_TRUSTED"
	ReasonKeyUnknown             = "KEY_UNKNOWN"
	ReasonKeyWrongPurpose        = "KEY_WRONG_PURPOSE"
	ReasonKeyEnvMismatch         = "KEY_ENV_MISMATCH"
	ReasonAlgMismatch            = "ALG_MISMATCH"
	ReasonSignatureInvalid       = "SIGNATURE_INVALID"
	ReasonReceiptMissing         = "RECEIPT_MISSING"
	ReasonReceiptInvalid         = "RECEIPT_INVALID"
	ReasonReceiptMismatch        = "RECEIPT_MISMATCH"
	ReasonReceiptAhead           = "RECEIPT_AHEAD_OF_SNAPSHOT"
	ReasonKeyNotActiveAtIssuance = "KEY_NOT_ACTIVE_AT_ISSUANCE"
	ReasonCompromiseWindow       = "KEY_COMPROMISE_WINDOW"
	ReasonKeyRevokedAtIssuance   = "KEY_REVOKED_AT_ISSUANCE"
	ReasonStatusListInvalid      = "STATUS_LIST_INVALID"
	ReasonStatusListNotAnchored  = "STATUS_LIST_NOT_ANCHORED"
	ReasonStatusListRollback     = "STATUS_LIST_ROLLBACK"
	ReasonStatusDataStale        = "TRUST_DATA_STALE"
	ReasonNotYetValid            = "CRED_NOT_YET_VALID"
	ReasonExpired                = "CRED_EXPIRED"
)

// Config configures a verifier.
type Config struct {
	// Environment is the one credentials are accepted from: a dev credential
	// is not valid to a test verifier (T-SIG-11).
	Environment string
	// MaxSnapshotAge bounds how old a checkpoint may be (§20.4 V3: 10 min).
	MaxSnapshotAge time.Duration
	// MaxStatusAge bounds how old a status list may be (§25.2: 15 min).
	MaxStatusAge time.Duration
	// Tolerance is the clock skew allowed on validity windows (§14.4: 60 s).
	Tolerance time.Duration
	// Now is the verifier's clock.
	Now     func() time.Time
	Version string
}

// Verifier checks credentials.
type Verifier struct {
	cfg      Config
	mu       sync.Mutex
	accepted *snapshot.Checkpoint
	lists    map[string]int64
}

// New builds a verifier.
func New(cfg Config) (*Verifier, error) {
	if cfg.MaxSnapshotAge == 0 {
		cfg.MaxSnapshotAge = 10 * time.Minute
	}
	if cfg.MaxStatusAge == 0 {
		cfg.MaxStatusAge = 15 * time.Minute
	}
	if cfg.Tolerance == 0 {
		cfg.Tolerance = time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Version == "" {
		cfg.Version = "verifier-v1"
	}
	switch cfg.Environment {
	case "dev", "test", "prod":
	default:
		return nil, fmt.Errorf("verifier: environment %q", cfg.Environment)
	}
	return &Verifier{cfg: cfg, lists: map[string]int64{}}, nil
}

// Accepted is the last checkpoint this verifier accepted: what a snapshot
// provider must extend.
func (v *Verifier) Accepted() (snapshot.Checkpoint, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.accepted == nil {
		return snapshot.Checkpoint{}, false
	}
	return *v.accepted, true
}

// State is what a verifier carries between calls: the last checkpoint it
// accepted and the newest version of each list it has seen. A relier that
// restarts restores it, or its rollback protection starts over.
type State struct {
	Accepted *snapshot.Checkpoint `json:"accepted,omitempty"`
	Lists    map[string]int64     `json:"lists"`
}

// State returns the verifier's state, to keep.
func (v *Verifier) State() State {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := State{Lists: make(map[string]int64, len(v.lists))}
	for k, n := range v.lists {
		out.Lists[k] = n
	}
	if v.accepted != nil {
		cp := *v.accepted
		out.Accepted = &cp
	}
	return out
}

// Restore resumes from a kept state. It only ever moves forward: a state
// older than what the verifier holds changes nothing.
func (v *Verifier) Restore(s State) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if s.Accepted != nil && (v.accepted == nil || s.Accepted.TreeSize > v.accepted.TreeSize) {
		cp := *s.Accepted
		v.accepted = &cp
	}
	for k, n := range s.Lists {
		if n > v.lists[k] {
			v.lists[k] = n
		}
	}
}

// Envelope is a PortableCredential as received: the issuer-signed bytes and
// signature, and the receipt's.
type Envelope struct {
	Signed        []byte
	Sig           []byte
	ReceiptSigned []byte
	ReceiptSig    []byte
}

// Result is §20.4's output contract.
type Result struct {
	Verdict           Verdict
	ReasonCodes       []string
	IssuerInstitution string
	KeyID             string
	ReceiptLogSeq     int64
	CheckpointSeq     int64
	VerifierVersion   string
	// Payload is the credential, once it parsed (V2).
	Payload *portable.Payload
}

func (v *Verifier) result(r Result, verdict Verdict, reason string) Result {
	r.Verdict = verdict
	if reason != "" {
		r.ReasonCodes = append(r.ReasonCodes, reason)
	}
	r.VerifierVersion = v.cfg.Version
	return r
}

// canonicalObject reads signing-object bytes that must be their own
// canonical form (V1): no duplicate keys, floats, nulls or re-ordering, and
// every string already NFC. The verifier never normalises — that would make
// several byte sequences verify as one payload — so a string an assembler
// did not normalise is refused, not repaired.
func canonicalObject(signed []byte) (signing.Object, bool) {
	canonical, err := canonjson.Canonicalize(signed)
	if err != nil || !bytes.Equal(canonical, signed) {
		return signing.Object{}, false
	}
	var tree any
	dec := json.NewDecoder(bytes.NewReader(signed))
	dec.UseNumber()
	if err := dec.Decode(&tree); err != nil || !allNFC(tree) {
		return signing.Object{}, false
	}
	var obj signing.Object
	if err := portable.Strict(signed, &obj); err != nil {
		return signing.Object{}, false
	}
	return obj, true
}

func allNFC(v any) bool {
	switch x := v.(type) {
	case string:
		return norm.NFC.IsNormalString(x)
	case map[string]any:
		for k, e := range x {
			if !norm.NFC.IsNormalString(k) || !allNFC(e) {
				return false
			}
		}
	case []any:
		for _, e := range x {
			if !allNFC(e) {
				return false
			}
		}
	}
	return true
}

// Verify runs V1–V10 on a credential against a snapshot.
func (v *Verifier) Verify(env Envelope, snap snapshot.Snapshot) Result {
	var r Result
	// V1: the bytes are their own canonical form.
	obj, ok := canonicalObject(env.Signed)
	if !ok {
		return v.result(r, Invalid, ReasonNonCanonical)
	}
	// V2: a PortableCredential of a schema this verifier reads.
	if obj.Ctx != signing.CtxCredential || obj.Hdr.Typ != portable.HeaderType {
		return v.result(r, Invalid, ReasonWrongContext)
	}
	p, err := portable.ParsePayload(obj.Payload)
	if err != nil || p.Provenance.CredentialSchemaVersion != portable.SchemaVersion {
		return v.result(r, Invalid, ReasonSchemaUnsupported)
	}
	r.Payload, r.IssuerInstitution, r.KeyID = &p, obj.Hdr.IssuerInstitutionID, obj.Hdr.KeyID
	if p.Environment != v.cfg.Environment {
		return v.result(r, Invalid, ReasonEnvironmentMismatch)
	}

	// V3: a fresh, signed snapshot that extends the last one accepted.
	if verdict, reason := v.acceptSnapshot(snap); verdict != Valid {
		return v.result(r, verdict, reason)
	}
	r.CheckpointSeq = snap.Checkpoint.Seq

	// V5: the issuer's credential_signing key, in this environment, under the
	// algorithm the registry records.
	key, ok := snap.Keys[obj.Hdr.KeyID]
	switch {
	case !ok || key.InstitutionID != obj.Hdr.IssuerInstitutionID:
		return v.result(r, Invalid, ReasonKeyUnknown)
	case key.Purpose != string(signing.PurposeCredentialSigning):
		return v.result(r, Invalid, ReasonKeyWrongPurpose)
	case key.Environment != v.cfg.Environment:
		return v.result(r, Invalid, ReasonKeyEnvMismatch)
	case key.Alg != string(obj.Hdr.Alg) || !signing.Algorithm(key.Alg).Allowed():
		return v.result(r, Invalid, ReasonAlgMismatch)
	}
	// V6: the signature, over exactly these bytes.
	if _, err := signing.Verify(signing.Key{KeyID: key.KeyID, Purpose: signing.PurposeCredentialSigning, Algorithm: signing.Ed25519,
		Public: key.Public}, signing.CtxCredential, env.Signed, env.Sig); err != nil {
		return v.result(r, Invalid, ReasonSignatureInvalid)
	}

	// V7: a receipt, by a root-certified trust_log key, for this credential,
	// within the snapshot.
	receipt, verdict, reason := v.receipt(env, obj, snap)
	if verdict != Valid {
		return v.result(r, verdict, reason)
	}
	r.ReceiptLogSeq = receipt.LogSeq

	// V4: the issuer existed, could issue, and was not revoked when the
	// credential was logged.
	inst, ok := snap.Institutions[obj.Hdr.IssuerInstitutionID]
	if !ok || !inst.CanIssueAt(receipt.LogSeq) || (inst.RevokedLogSeq != 0 && receipt.LogSeq >= inst.RevokedLogSeq) {
		return v.result(r, Invalid, ReasonIssuerNotTrusted)
	}

	// V8: the key was ACTIVE at the receipt's position.
	if key.ActivatedLogSeq == 0 || receipt.LogSeq < key.ActivatedLogSeq ||
		(key.RetiringLogSeq != 0 && receipt.LogSeq >= key.RetiringLogSeq) {
		return v.result(r, Invalid, ReasonKeyNotActiveAtIssuance)
	}
	// V9: a revoked key's credentials, judged by position — never by the
	// signer's clock, which a thief sets.
	if key.RevokedLogSeq != 0 {
		switch {
		case receipt.LogSeq >= key.RevokedLogSeq:
			return v.result(r, Invalid, ReasonKeyRevokedAtIssuance)
		case key.RevocationReason == "COMPROMISED" && receipt.LogSeq >= key.CompromisedSinceLogSeq:
			return v.result(r, Suspect, ReasonCompromiseWindow)
		}
	}
	// V10.
	return v.result(r, Valid, "")
}

// acceptSnapshot is V3.
func (v *Verifier) acceptSnapshot(snap snapshot.Snapshot) (Verdict, string) {
	cp := snap.Checkpoint
	key, ok := snap.PlatformKeyAt(string(signing.PurposeRegistryOps), cp.SignerKeyID, cp.TreeSize)
	if !ok {
		return Unknown, ReasonSnapshotInvalid
	}
	obj, err := signing.Verify(signing.Key{KeyID: cp.SignerKeyID, Purpose: signing.PurposeRegistryOps, Algorithm: signing.Ed25519,
		Public: key}, signing.CtxRegistryCheckpoint, cp.SignedBytes, cp.Signature)
	if err != nil {
		return Unknown, ReasonSnapshotInvalid
	}
	var signed struct {
		RegistryID    string `json:"registry_id"`
		CheckpointSeq int64  `json:"checkpoint_seq"`
		TreeSize      int64  `json:"tree_size"`
		HeadHash      string `json:"head_hash"`
		IssuedAt      string `json:"issued_at"`
	}
	if err := portable.Strict(obj.Payload, &signed); err != nil {
		return Unknown, ReasonSnapshotInvalid
	}
	issuedAt, err := time.Parse(time.RFC3339Nano, signed.IssuedAt)
	if err != nil || signed.RegistryID != cp.RegistryID || signed.CheckpointSeq != cp.Seq || signed.TreeSize != cp.TreeSize ||
		signed.HeadHash != base64.RawURLEncoding.EncodeToString(cp.HeadHash) || !issuedAt.Equal(cp.IssuedAt) {
		return Unknown, ReasonSnapshotInvalid
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if last := v.accepted; last != nil {
		switch {
		case last.RegistryID != cp.RegistryID:
			return Invalid, ReasonSnapshotRollback
		case cp.TreeSize < last.TreeSize:
			return Invalid, ReasonSnapshotRollback
		case cp.TreeSize == last.TreeSize && !bytes.Equal(cp.HeadHash, last.HeadHash):
			return Invalid, ReasonSnapshotRollback
		case cp.TreeSize > last.TreeSize && (snap.Since != last.TreeSize ||
			!snapshot.Extends(last.HeadHash, last.TreeSize, snap.Links, cp.HeadHash, cp.TreeSize)):
			// A fork: a head that does not grow from the one accepted.
			return Invalid, ReasonSnapshotRollback
		}
	} else if !snapshot.Extends(make([]byte, sha256.Size), 0, snap.Links, cp.HeadHash, cp.TreeSize) || snap.Since != 0 {
		return Unknown, ReasonSnapshotInvalid
	}
	if v.cfg.Now().Sub(cp.IssuedAt) > v.cfg.MaxSnapshotAge {
		return Unknown, ReasonSnapshotStale
	}
	if v.accepted == nil || cp.TreeSize > v.accepted.TreeSize {
		accepted := cp
		v.accepted = &accepted
	}
	return Valid, ""
}

// receipt is V7.
func (v *Verifier) receipt(env Envelope, cred signing.Object, snap snapshot.Snapshot) (portable.ReceiptPayload, Verdict, string) {
	if len(env.ReceiptSigned) == 0 || len(env.ReceiptSig) == 0 {
		return portable.ReceiptPayload{}, Invalid, ReasonReceiptMissing
	}
	obj, ok := canonicalObject(env.ReceiptSigned)
	if !ok || obj.Ctx != signing.CtxIssuanceReceipt || obj.Hdr.Typ != portable.ReceiptHeaderType || obj.Hdr.IssuerInstitutionID != "" {
		return portable.ReceiptPayload{}, Invalid, ReasonReceiptInvalid
	}
	var p portable.ReceiptPayload
	if err := portable.Strict(obj.Payload, &p); err != nil || p.LogSeq < 1 {
		return portable.ReceiptPayload{}, Invalid, ReasonReceiptInvalid
	}
	if p.LogSeq > snap.Checkpoint.TreeSize {
		// Logged after the snapshot's checkpoint: a newer snapshot will know.
		return p, Unknown, ReasonReceiptAhead
	}
	key, ok := snap.PlatformKeyAt(string(signing.PurposeTrustLog), obj.Hdr.KeyID, p.LogSeq)
	if !ok {
		return p, Invalid, ReasonReceiptInvalid
	}
	if _, err := signing.Verify(signing.Key{KeyID: obj.Hdr.KeyID, Purpose: signing.PurposeTrustLog, Algorithm: signing.Ed25519, Public: key},
		signing.CtxIssuanceReceipt, env.ReceiptSigned, env.ReceiptSig); err != nil {
		return p, Invalid, ReasonReceiptInvalid
	}
	sum := sha256.Sum256(env.Signed)
	if p.CredentialDigest != base64.RawURLEncoding.EncodeToString(sum[:]) || p.IssuerInstitutionID != cred.Hdr.IssuerInstitutionID ||
		p.KeyID != cred.Hdr.KeyID || p.RegistryID != snap.Checkpoint.RegistryID {
		return p, Invalid, ReasonReceiptMismatch
	}
	return p, Valid, ""
}

// Status is a credential's entry in its issuer's status list.
type Status string

// Statuses (§25.2: 00, 01, 10, 11).
const (
	StatusActive     Status = "ACTIVE"
	StatusSuspended  Status = "SUSPENDED"
	StatusRevoked    Status = "REVOKED"
	StatusSuperseded Status = "SUPERSEDED"
)

var statuses = map[int]Status{portable.StatusActive: StatusActive, portable.StatusSuspended: StatusSuspended,
	portable.StatusRevoked: StatusRevoked, portable.StatusSuperseded: StatusSuperseded}

// StatusResult is a status check's answer: whether the list could be trusted
// (VALID, INVALID or UNKNOWN) and, if so, what it says.
type StatusResult struct {
	Verdict     Verdict
	Status      Status
	ListVersion int64
	ReasonCodes []string
}

// Status checks a credential's status in a status list (08 §25.2): the list
// signed by its issuer's status_signing key, anchored in the snapshot, fresh,
// and not older than a version this verifier has already seen.
func (v *Verifier) Status(p portable.Payload, issuerInstitutionID string, listSigned, listSig []byte, snap snapshot.Snapshot) StatusResult {
	bad := func(verdict Verdict, reason string) StatusResult {
		return StatusResult{Verdict: verdict, ReasonCodes: []string{reason}}
	}
	obj, ok := canonicalObject(listSigned)
	if !ok || obj.Ctx != signing.CtxStatusList || obj.Hdr.Typ != portable.StatusListHeaderType || obj.Hdr.IssuerInstitutionID != issuerInstitutionID {
		return bad(Invalid, ReasonStatusListInvalid)
	}
	var list portable.StatusListPayload
	if err := portable.Strict(obj.Payload, &list); err != nil || list.ListID != p.Status.ListID {
		return bad(Invalid, ReasonStatusListInvalid)
	}
	bits, err := portable.DecodeBits(list)
	if err != nil {
		return bad(Invalid, ReasonStatusListInvalid)
	}
	sum := sha256.Sum256(listSigned)
	anchors := snap.Lists[snapshot.ListKey(issuerInstitutionID, list.ListID)]
	i := slices.IndexFunc(anchors, func(a snapshot.ListAnchor) bool {
		return a.Version == list.ListVersion && bytes.Equal(a.Digest, sum[:]) && a.KeyID == obj.Hdr.KeyID
	})
	if i < 0 {
		return bad(Unknown, ReasonStatusListNotAnchored)
	}
	anchor := anchors[i]
	key, ok := snap.Keys[obj.Hdr.KeyID]
	if !ok || key.InstitutionID != issuerInstitutionID || key.Purpose != string(signing.PurposeStatusSigning) ||
		key.ActivatedLogSeq == 0 || anchor.LogSeq < key.ActivatedLogSeq ||
		(key.RetiringLogSeq != 0 && anchor.LogSeq >= key.RetiringLogSeq) ||
		(key.RevokedLogSeq != 0 && (anchor.LogSeq >= key.RevokedLogSeq ||
			(key.RevocationReason == "COMPROMISED" && anchor.LogSeq >= key.CompromisedSinceLogSeq))) {
		return bad(Invalid, ReasonStatusListInvalid)
	}
	if _, err := signing.Verify(signing.Key{KeyID: key.KeyID, Purpose: signing.PurposeStatusSigning, Algorithm: signing.Ed25519,
		Public: key.Public}, signing.CtxStatusList, listSigned, listSig); err != nil {
		return bad(Invalid, ReasonStatusListInvalid)
	}
	now := v.cfg.Now()
	published, err1 := time.Parse(time.RFC3339Nano, list.PublishedAt)
	next, err2 := time.Parse(time.RFC3339Nano, list.NextPublicationBy)
	if err1 != nil || err2 != nil {
		return bad(Invalid, ReasonStatusListInvalid)
	}
	if now.Sub(published) > v.cfg.MaxStatusAge || now.After(next.Add(v.cfg.Tolerance)) {
		return bad(Unknown, ReasonStatusDataStale)
	}
	listKey := snapshot.ListKey(issuerInstitutionID, list.ListID)
	v.mu.Lock()
	if seen := v.lists[listKey]; list.ListVersion < seen {
		v.mu.Unlock()
		return bad(Invalid, ReasonStatusListRollback)
	}
	v.lists[listKey] = list.ListVersion
	v.mu.Unlock()
	entry, err := portable.Entry(bits, p.Status.Index)
	if err != nil {
		return bad(Invalid, ReasonStatusListInvalid)
	}
	return StatusResult{Verdict: Valid, Status: statuses[entry], ListVersion: list.ListVersion}
}

// ErrOutsideValidity is a credential presented outside its validity window.
var ErrOutsideValidity = errors.New("verifier: the credential is outside its validity window")

// Validity checks a credential's window against the verifier's clock, within
// the tolerance (§14.4), returning a reason code when it is outside.
func (v *Verifier) Validity(p portable.Payload) (string, error) {
	now := v.cfg.Now()
	from, err1 := time.Parse(time.RFC3339Nano, p.ValidFrom)
	until, err2 := time.Parse(time.RFC3339Nano, p.ValidUntil)
	switch {
	case err1 != nil || err2 != nil:
		return ReasonSchemaUnsupported, ErrOutsideValidity
	case now.Add(v.cfg.Tolerance).Before(from):
		return ReasonNotYetValid, ErrOutsideValidity
	case !now.Before(until.Add(v.cfg.Tolerance)):
		return ReasonExpired, ErrOutsideValidity
	}
	return "", nil
}
