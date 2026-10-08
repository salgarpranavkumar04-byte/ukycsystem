package trust

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/institution"
	"ukyc/services/api-gateway/internal/domain/signingkey"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
)

// Status-list anchoring (08 §25.2; §21.2 STATUS_LIST_PUBLISHED). An issuer
// signs each version of a status list with its status_signing key; the
// registry anchors the version's digest at a log position, so a relier can
// judge the list's signing key by that position and refuse a list rolled back
// to an earlier version.

// StatusListPublishedBody is a STATUS_LIST_PUBLISHED entry. KeyID goes beyond
// §21.2's fields: it names the key the list was signed with, so the log alone
// says which key vouched for which list, and reconciliation can match the
// issuer agent's signature to it.
type StatusListPublishedBody struct {
	IssuerInstitutionID string `json:"issuer_institution_id"`
	ListID              string `json:"list_id"`
	ListVersion         int64  `json:"list_version"`
	ListDigest          string `json:"list_digest"`
	KeyID               string `json:"key_id"`
}

// Reason codes for a status list the registry will not anchor.
const (
	ReasonStatusListMalformed = "STATUS_LIST_MALFORMED"
	ReasonListVersionStale    = "STATUS_LIST_VERSION_NOT_NEWER"
)

// AnchorStatusListIn anchors a signed status list version inside a unit, so
// the issuer's own record of the version commits with its entry.
//
// Under the registry head lock: the list must be a well-formed 2-bit list,
// signed by its issuer's ACTIVE status_signing key, newer than the last
// version anchored for it, and its issuer not REVOKED — a suspended issuer
// still publishes, because revocations must still reach reliers. The same
// bytes anchored again return the entry they got the first time.
func (l *Log) AnchorStatusListIn(ctx context.Context, u *applier.Unit, signed, sig []byte) (Entry, error) {
	if canonical, err := canonjson.Canonicalize(signed); err != nil || !bytes.Equal(canonical, signed) {
		return Entry{}, fsm.PreconditionFailed(ReasonStatusListMalformed, "the signing object is not in canonical form")
	}
	var obj signing.Object
	if err := portable.Strict(signed, &obj); err != nil {
		return Entry{}, fsm.PreconditionFailed(ReasonStatusListMalformed, "the signing object does not parse: %v", err)
	}
	if obj.Ctx != signing.CtxStatusList || obj.Hdr.Typ != portable.StatusListHeaderType {
		return Entry{}, fsm.PreconditionFailed(ReasonStatusListMalformed, "%q/%q is not a status list", obj.Ctx, obj.Hdr.Typ)
	}
	issuer, err := uuid.Parse(obj.Hdr.IssuerInstitutionID)
	if err != nil {
		return Entry{}, fsm.PreconditionFailed(ReasonStatusListMalformed, "the issuer is not an institution id")
	}
	var p portable.StatusListPayload
	if err := portable.Strict(obj.Payload, &p); err != nil {
		return Entry{}, fsm.PreconditionFailed(ReasonStatusListMalformed, "%v", err)
	}
	if _, err := portable.DecodeBits(p); err != nil || !ValidKeyID(p.ListID) || p.ListVersion < 1 {
		return Entry{}, fsm.PreconditionFailed(ReasonStatusListMalformed, "list %q version %d is not a well-formed status list", p.ListID, p.ListVersion)
	}
	sum := sha256.Sum256(signed)
	digest := base64.RawURLEncoding.EncodeToString(sum[:])

	if err := l.lockHead(ctx, u); err != nil {
		return Entry{}, err
	}
	tx := u.Tx()
	k, err := LoadKey(ctx, tx, l.registryID, obj.Hdr.KeyID)
	if fsm.IsCode(err, fsm.CodeNotFound) {
		return Entry{}, fsm.PreconditionFailed(ReasonKeyUnknown, "key %s is not in the registry", obj.Hdr.KeyID)
	}
	if err != nil {
		return Entry{}, err
	}
	if k.InstitutionID != issuer || k.Purpose != signing.PurposeStatusSigning {
		return Entry{}, fsm.PreconditionFailed(ReasonKeyWrongPurpose, "key %s is not %s's status_signing key", k.KeyID, issuer)
	}
	pub, err := k.Signing()
	if err != nil {
		return Entry{}, fsm.PreconditionFailed(ReasonKeyWrongPurpose, "%v", err)
	}
	if _, err := signing.Verify(signing.Key{KeyID: k.KeyID, Purpose: k.Purpose, Algorithm: signing.Ed25519, Public: pub},
		signing.CtxStatusList, signed, sig); err != nil {
		return Entry{}, fsm.PreconditionFailed(ReasonSignatureInvalid, "the list's signature does not verify under %s: %v", k.KeyID, err)
	}

	anchored, err := l.statusListVersions(ctx, tx, issuer, p.ListID)
	if err != nil {
		return Entry{}, err
	}
	for _, e := range anchored {
		if e.body.ListVersion == p.ListVersion && e.body.ListDigest == digest {
			return e.entry, nil
		}
	}
	if n := len(anchored); n > 0 && anchored[n-1].body.ListVersion >= p.ListVersion {
		return Entry{}, fsm.PreconditionFailed(ReasonListVersionStale, "list %s is at version %d; %d is not newer", p.ListID,
			anchored[n-1].body.ListVersion, p.ListVersion)
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
		return Entry{}, fmt.Errorf("trust: read the database clock: %w", err)
	}
	if k.State != signingkey.StateActive || !now.Before(k.ValidUntil) {
		return Entry{}, fsm.PreconditionFailed(ReasonKeyNotActive, "key %s is %s", k.KeyID, k.State)
	}
	v, registry, err := LoadInstitution(ctx, tx, issuer)
	if err != nil && !fsm.IsCode(err, fsm.CodeNotFound) {
		return Entry{}, err
	}
	if err != nil || registry != l.registryID || (v.State != institution.StateActive && v.State != institution.StateSuspended) {
		return Entry{}, fsm.PreconditionFailed(ReasonIssuerNotTrusted, "institution %s may not publish in registry %s", issuer, l.registryID)
	}
	return l.AppendIn(ctx, u, EntryStatusListPublished, StatusListPublishedBody{
		IssuerInstitutionID: issuer.String(), ListID: p.ListID, ListVersion: p.ListVersion, ListDigest: digest, KeyID: k.KeyID,
	})
}

type anchoredList struct {
	entry Entry
	body  StatusListPublishedBody
}

// statusListVersions are a list's anchored versions, in log order.
func (l *Log) statusListVersions(ctx context.Context, db DB, issuer uuid.UUID, listID string) ([]anchoredList, error) {
	rows, err := db.Query(ctx, `
		SELECT registry_id, log_seq, entry_type, body::text, body_digest, prev_entry_hash, entry_hash,
		       signed_bytes, signature, signer_key_id, appended_at
		  FROM registry_entries
		 WHERE registry_id = $1 AND entry_type = 'STATUS_LIST_PUBLISHED'
		   AND body->>'issuer_institution_id' = $2 AND body->>'list_id' = $3
		 ORDER BY log_seq`, l.registryID, issuer.String(), listID)
	if err != nil {
		return nil, fmt.Errorf("trust: read the list's versions: %w", err)
	}
	entries, err := scanEntries(rows)
	if err != nil {
		return nil, err
	}
	out := make([]anchoredList, 0, len(entries))
	for _, e := range entries {
		var b StatusListPublishedBody
		if err := strictBody(e, &b); err != nil {
			return nil, err
		}
		out = append(out, anchoredList{entry: e, body: b})
	}
	return out, nil
}

// statusListPublished checks a STATUS_LIST_PUBLISHED entry against the log
// before it: signed by the issuer's ACTIVE status_signing key at this
// position, for an issuer not revoked, each list's versions increasing. The
// list's own signature is not in the log — its digest is — so that the
// registry checked it is the one thing a replay cannot re-check.
func (p *Projection) statusListPublished(e Entry, versions map[string]int64) error {
	var b StatusListPublishedBody
	if err := strictBody(e, &b); err != nil {
		return err
	}
	if d, err := base64.RawURLEncoding.DecodeString(b.ListDigest); err != nil || len(d) != sha256.Size {
		return fmt.Errorf("entry %d: list_digest is not a SHA-256 digest", e.LogSeq)
	}
	id, err := uuid.Parse(b.IssuerInstitutionID)
	v, ok := p.Institutions[id]
	if err != nil || !ok || (v.State != institution.StateActive && v.State != institution.StateSuspended) {
		return fmt.Errorf("entry %d: institution %s may not publish at this position", e.LogSeq, b.IssuerInstitutionID)
	}
	k, ok := p.Keys[b.KeyID]
	if !ok || k.InstitutionID != id || k.Purpose != signing.PurposeStatusSigning || k.State != signingkey.StateActive {
		return fmt.Errorf("entry %d: %s is not institution %s's ACTIVE status_signing key here", e.LogSeq, b.KeyID, id)
	}
	list := b.IssuerInstitutionID + "/" + b.ListID
	if b.ListVersion <= versions[list] {
		return fmt.Errorf("entry %d: list %s version %d does not follow version %d", e.LogSeq, b.ListID, b.ListVersion, versions[list])
	}
	versions[list] = b.ListVersion
	return nil
}
