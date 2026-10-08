package trust

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/institution"
	"ukyc/services/api-gateway/internal/snapshot"
)

// SnapshotProvider builds a relying party's snapshot of the registry (06 §21.5):
// the log verified from genesis against the pinned roots up to its latest
// signed checkpoint, projected into plain values for the isolated verifier.
// It is the relier's side of trusting the registry; the verifier then checks
// only what it can check alone — the checkpoint's signature, and that it
// extends the last one it accepted.
type SnapshotProvider struct {
	db         DB
	registryID string
	roots      []Root
}

// NewSnapshotProvider builds a provider for one registry, pinning its roots.
func NewSnapshotProvider(db DB, registryID string, roots []Root) (*SnapshotProvider, error) {
	switch {
	case db == nil:
		return nil, errors.New("trust: a snapshot provider needs the registry to read")
	case !ValidRegistryID(registryID):
		return nil, fmt.Errorf("trust: %q is not a registry id", registryID)
	case len(roots) == 0:
		return nil, errors.New("trust: a snapshot provider pins at least one root")
	}
	return &SnapshotProvider{db: db, registryID: registryID, roots: roots}, nil
}

// ErrRegistryBehind means the registry's latest checkpoint is older than the
// one the verifier accepted: a rollback the verifier must not be offered.
var ErrRegistryBehind = errors.New("trust: the registry's checkpoint is behind the verifier's")

// Latest is the registry at its latest checkpoint, with the entry headers that
// carry it from lastAccepted (TreeSize 0 for a verifier that has accepted
// none).
func (p *SnapshotProvider) Latest(ctx context.Context, lastAccepted snapshot.Checkpoint) (snapshot.Snapshot, error) {
	cp, err := LatestCheckpoint(ctx, p.db, p.registryID)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	entries, err := Entries(ctx, p.db, p.registryID, 1, cp.TreeSize)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	return SnapshotAt(p.registryID, p.roots, cp, entries, lastAccepted)
}

// SnapshotAt builds a snapshot from a checkpoint and the entries it covers,
// read from wherever the relier reads them — the database, or the registry's
// API — and verified here, from genesis, against the pinned roots.
func SnapshotAt(registryID string, roots []Root, cp Checkpoint, entries []Entry, lastAccepted snapshot.Checkpoint) (snapshot.Snapshot, error) {
	if cp.TreeSize < lastAccepted.TreeSize {
		return snapshot.Snapshot{}, fmt.Errorf("%w: %d < %d", ErrRegistryBehind, cp.TreeSize, lastAccepted.TreeSize)
	}
	if int64(len(entries)) < cp.TreeSize {
		return snapshot.Snapshot{}, fmt.Errorf("trust: %d entries for a checkpoint of %d", len(entries), cp.TreeSize)
	}
	entries = entries[:cp.TreeSize]
	keys, err := KeysFromLog(registryID, entries, roots)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	if err := VerifyCheckpoint(cp, entries, keys); err != nil {
		return snapshot.Snapshot{}, err
	}
	proj, err := Project(entries)
	if err != nil {
		return snapshot.Snapshot{}, err
	}

	s := snapshot.Snapshot{
		Checkpoint: snapshot.Checkpoint{RegistryID: cp.RegistryID, Seq: cp.Seq, TreeSize: cp.TreeSize, HeadHash: cp.HeadHash,
			IssuedAt: cp.IssuedAt, SignedBytes: cp.SignedBytes, Signature: cp.Signature, SignerKeyID: cp.SignerKeyID},
		Since: lastAccepted.TreeSize, Institutions: map[string]snapshot.Institution{}, Keys: map[string]snapshot.Key{},
		Lists: map[string][]snapshot.ListAnchor{}, DocumentIssuerKeys: map[string]snapshot.DocumentIssuerKey{},
	}
	for id, k := range proj.DocumentIssuerKeys {
		pub, err := base64.RawURLEncoding.DecodeString(k.body.PublicKey)
		if err != nil {
			return snapshot.Snapshot{}, fmt.Errorf("document-issuer key %s: %w", id, err)
		}
		s.DocumentIssuerKeys[id] = snapshot.DocumentIssuerKey{KeyID: id, DocumentIssuerID: k.body.DocumentIssuerID,
			Environment: k.body.Environment, Public: pub, FromLogSeq: k.fromSeq, RevokedLogSeq: k.revokedAtSeq}
	}
	for _, e := range entries[lastAccepted.TreeSize:] {
		s.Links = append(s.Links, snapshot.Link{LogSeq: e.LogSeq, EntryType: string(e.Type), BodyDigest: e.BodyDigest})
	}
	for _, c := range keys.Certified() {
		s.PlatformKeys = append(s.PlatformKeys, snapshot.PlatformKey{KeyID: c.KeyID, Purpose: string(c.Purpose), Public: c.Public,
			FromSeq: c.FromSeq, UntilSeq: c.UntilSeq})
	}
	for id, v := range proj.Institutions {
		s.Institutions[id.String()] = snapshot.Institution{ID: id.String(), State: string(v.State)}
	}
	for id, k := range proj.Keys {
		s.Keys[id] = snapshot.Key{
			KeyID: k.KeyID, InstitutionID: k.InstitutionID.String(), Purpose: string(k.Purpose), Alg: "Ed25519", Environment: k.Environment,
			Public: k.PublicKey, State: string(k.State), RevocationReason: k.RevocationReason, RegisteredLogSeq: k.RegisteredLogSeq,
			ActivatedLogSeq: k.ActivatedLogSeq, RetiringLogSeq: k.RetiringLogSeq, RevokedLogSeq: k.RevokedLogSeq,
			CompromisedSinceLogSeq: k.CompromisedSinceLogSeq,
		}
	}
	// What each institution could do, and when it was revoked, by position;
	// and every list version anchored.
	for _, e := range entries {
		switch e.Type {
		case EntryInstitutionCapabilityChanged:
			var b InstitutionCapabilityChangedBody
			if err := json.Unmarshal(e.Body, &b); err != nil {
				return snapshot.Snapshot{}, fmt.Errorf("entry %d: %w", e.LogSeq, err)
			}
			capability(s, b.InstitutionID, e.LogSeq, b.CanIssue)
		case EntryInstitutionStatusChanged:
			var b InstitutionStatusChangedBody
			if err := json.Unmarshal(e.Body, &b); err != nil {
				return snapshot.Snapshot{}, fmt.Errorf("entry %d: %w", e.LogSeq, err)
			}
			if b.To == string(institution.StateRevoked) {
				capability(s, b.InstitutionID, e.LogSeq, false)
				inst := s.Institutions[b.InstitutionID]
				inst.RevokedLogSeq = e.LogSeq
				s.Institutions[b.InstitutionID] = inst
			}
		case EntryStatusListPublished:
			var b StatusListPublishedBody
			if err := json.Unmarshal(e.Body, &b); err != nil {
				return snapshot.Snapshot{}, fmt.Errorf("entry %d: %w", e.LogSeq, err)
			}
			digest, err := base64.RawURLEncoding.DecodeString(b.ListDigest)
			if err != nil {
				return snapshot.Snapshot{}, fmt.Errorf("entry %d: list_digest: %w", e.LogSeq, err)
			}
			k := snapshot.ListKey(b.IssuerInstitutionID, b.ListID)
			s.Lists[k] = append(s.Lists[k], snapshot.ListAnchor{IssuerInstitutionID: b.IssuerInstitutionID, ListID: b.ListID,
				Version: b.ListVersion, LogSeq: e.LogSeq, Digest: digest, KeyID: b.KeyID})
		}
	}
	return s, nil
}

func capability(s snapshot.Snapshot, institutionID string, seq int64, canIssue bool) {
	if _, err := uuid.Parse(institutionID); err != nil {
		return
	}
	inst := s.Institutions[institutionID]
	inst.Capabilities = append(inst.Capabilities, snapshot.Capability{LogSeq: seq, CanIssue: canIssue})
	s.Institutions[institutionID] = inst
}
