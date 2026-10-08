package credential

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
)

// Status-list publication (08 §25.2). Each version of a list is every entry
// of it — so the index a relier checks is never revealed — signed by the
// issuer's status_signing key in its own agent and anchored in the registry.
// A list is published within minutes of a change and at least every
// Heartbeat regardless, so a relier's freshness bound holds.

// Anchor anchors a signed list version in the trust registry, inside a unit.
type Anchor interface {
	AnchorStatusListIn(ctx context.Context, u *applier.Unit, signed, sig []byte) (trust.Entry, error)
}

// PublisherOptions configure publication.
type PublisherOptions struct {
	RegistryID string
	// Heartbeat is the longest a list goes unpublished: its versions promise
	// the next by then (next_publication_by). Default 15 minutes.
	Heartbeat time.Duration
	// Lead is how early before that promise a list is republished. Default a
	// third of Heartbeat.
	Lead time.Duration
	// RetryAfter is how long a list whose publication failed waits. Default 5
	// minutes.
	RetryAfter time.Duration
}

// Publisher publishes status lists.
type Publisher struct {
	app     *applier.Applier
	db      DB
	signers Signers
	anchor  Anchor
	opts    PublisherOptions
}

// NewPublisher builds a publisher.
func NewPublisher(app *applier.Applier, db DB, signers Signers, anchor Anchor, opts PublisherOptions) (*Publisher, error) {
	if opts.Heartbeat == 0 {
		opts.Heartbeat = 15 * time.Minute
	}
	if opts.Lead == 0 {
		opts.Lead = opts.Heartbeat / 3
	}
	if opts.RetryAfter == 0 {
		opts.RetryAfter = 5 * time.Minute
	}
	switch {
	case app == nil || db == nil || signers == nil || anchor == nil:
		return nil, errors.New("credential: a publisher needs an applier, a database, signers and the registry")
	case !trust.ValidRegistryID(opts.RegistryID):
		return nil, errors.New("credential: a publisher names its registry")
	case opts.Lead <= 0 || opts.Lead >= opts.Heartbeat:
		return nil, errors.New("credential: a list is republished some time before its heartbeat runs out")
	}
	return &Publisher{app: app, db: db, signers: signers, anchor: anchor, opts: opts}, nil
}

// PublishDue publishes every list that changed, has never been published, or
// is within Lead of its promised next publication. A list that fails waits
// RetryAfter; the rest carry on.
func (p *Publisher) PublishDue(ctx context.Context, tenants []uuid.UUID, limit int) (int, error) {
	var tenantFilter any
	if len(tenants) > 0 {
		tenantFilter = tenants
	}
	rows, err := p.db.Query(ctx, `
		SELECT l.list_id FROM status_lists l
		  LEFT JOIN LATERAL (SELECT max(next_publication_by) AS due FROM status_list_versions v WHERE v.list_id = l.list_id) v ON true
		 WHERE l.publish_after <= now()
		   AND (l.dirty OR v.due IS NULL OR v.due - $1::interval <= now())
		   AND ($2::uuid[] IS NULL OR l.tenant_id = ANY($2::uuid[]))
		 ORDER BY l.list_id LIMIT $3`, p.opts.Lead.String(), tenantFilter, limit)
	if err != nil {
		return 0, fmt.Errorf("credential: find lists to publish: %w", err)
	}
	var due []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		due = append(due, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	var failed error
	for _, id := range due {
		if err := p.Publish(ctx, id); err != nil {
			failed = errors.Join(failed, err)
			if _, err := p.db.Exec(context.WithoutCancel(ctx), `
				UPDATE status_lists SET publish_after = now() + $2::interval WHERE list_id = $1`, id, p.opts.RetryAfter.String()); err != nil {
				failed = errors.Join(failed, err)
			}
			continue
		}
		n++
	}
	return n, failed
}

// statusBits maps a credential's latest status event to its two bits.
// Expiry is not a list status: the signed validity already says it.
var statusBits = map[string]int{
	"ACTIVE": portable.StatusActive, "REINSTATED": portable.StatusActive,
	"SUSPENDED": portable.StatusSuspended, "REVOKED": portable.StatusRevoked, "SUPERSEDED": portable.StatusSuperseded,
}

// Publish signs and anchors a list's next version.
func (p *Publisher) Publish(ctx context.Context, listID string) error {
	var (
		tenant, institution uuid.UUID
		size                int
		generation          time.Time
		last                int64
	)
	if err := p.db.QueryRow(ctx, `
		SELECT l.tenant_id, l.institution_id, l.size, l.updated_at,
		       coalesce((SELECT max(list_version) FROM status_list_versions v WHERE v.list_id = l.list_id), 0)
		  FROM status_lists l WHERE l.list_id = $1`, listID).Scan(&tenant, &institution, &size, &generation, &last); err != nil {
		return fmt.Errorf("credential: read status list %s: %w", listID, err)
	}
	bits := make([]byte, size*portable.BitsPerEntry/8)
	rows, err := p.db.Query(ctx, `
		SELECT c.status_index, e.status
		  FROM credentials c
		  JOIN LATERAL (SELECT status FROM credential_status_events e
		                 WHERE e.credential_id = c.credential_id AND e.status <> 'EXPIRED'
		                 ORDER BY e.seq DESC LIMIT 1) e ON true
		 WHERE c.status_list_id = $1`, listID)
	if err != nil {
		return fmt.Errorf("credential: read the list's statuses: %w", err)
	}
	for rows.Next() {
		var (
			index  int
			status string
		)
		if err := rows.Scan(&index, &status); err != nil {
			rows.Close()
			return err
		}
		v, ok := statusBits[status]
		if !ok {
			rows.Close()
			return fmt.Errorf("credential: status %q has no list value", status)
		}
		if err := portable.SetEntry(bits, index, v); err != nil {
			rows.Close()
			return err
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	encoded, err := portable.EncodeBits(bits)
	if err != nil {
		return err
	}
	key, ok, err := trust.ActiveKey(ctx, p.db, p.opts.RegistryID, institution, signing.PurposeStatusSigning)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("credential: institution %s has no ACTIVE status_signing key; list %s is not published", institution, listID)
	}
	var now time.Time
	if err := p.db.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
		return fmt.Errorf("credential: read the database clock: %w", err)
	}
	now = now.UTC().Truncate(time.Second)
	next := now.Add(p.opts.Heartbeat)
	payload := portable.StatusListPayload{
		ListID: listID, ListVersion: last + 1, BitsPerEntry: portable.BitsPerEntry, Size: size,
		Encoding: portable.StatusListEncoding, Bits: encoded,
		PublishedAt: now.Format(time.RFC3339), NextPublicationBy: next.Format(time.RFC3339),
	}
	signed, err := signing.Build(signing.CtxStatusList, signing.Header{
		Typ: portable.StatusListHeaderType, IssuerInstitutionID: institution.String(), KeyID: key.KeyID, Alg: signing.Ed25519,
	}, payload)
	if err != nil {
		return err
	}
	signature, err := p.signers.Sign(ctx, institution, key.KeyID, signed, fmt.Sprintf("status-list:%s:%d", listID, payload.ListVersion))
	if err != nil {
		return err
	}
	sig := signature.Bytes
	pub, err := key.Signing()
	if err != nil {
		return fmt.Errorf("credential: %w", err)
	}
	if _, err := signing.Verify(signing.Key{KeyID: key.KeyID, Purpose: key.Purpose, Algorithm: signing.Ed25519, Public: pub},
		signing.CtxStatusList, signed, sig); err != nil {
		return fmt.Errorf("credential: the agent's list signature does not verify under registry key %s: %w", key.KeyID, err)
	}
	digest := sha256.Sum256(signed)
	return p.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx); err != nil {
			return err
		}
		entry, err := p.anchor.AnchorStatusListIn(ctx, u, signed, sig)
		if err != nil {
			return err
		}
		tx := u.Tx()
		if _, err := tx.Exec(ctx, `
			INSERT INTO status_list_versions (list_id, list_version, institution_id, signed_bytes, signature, key_id, list_digest,
				registry_log_seq, published_at, next_publication_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, listID, payload.ListVersion, institution, signed, sig, key.KeyID, digest[:],
			entry.LogSeq, now, next); err != nil {
			return fmt.Errorf("credential: record list version: %w", err)
		}
		// Clean only if nothing changed since the bits were read: a status
		// change meanwhile left the list dirty, and it goes out again.
		if _, err := tx.Exec(ctx, `
			UPDATE status_lists SET dirty = false, publish_after = now() WHERE list_id = $1 AND updated_at = $2`, listID, generation); err != nil {
			return fmt.Errorf("credential: mark the list published: %w", err)
		}
		return nil
	})
}

// PublishedList is a list's latest version as the registry anchored it.
type PublishedList struct {
	ListID         string
	ListVersion    int64
	InstitutionID  uuid.UUID
	SignedBytes    []byte
	Signature      []byte
	KeyID          string
	RegistryLogSeq int64
}

// LatestList reads a list's latest published version.
func LatestList(ctx context.Context, db Reader, institutionID uuid.UUID, listID string) (PublishedList, error) {
	var l PublishedList
	err := db.QueryRow(ctx, `
		SELECT list_id, list_version, institution_id, signed_bytes, signature, key_id, registry_log_seq
		  FROM status_list_versions WHERE list_id = $1 AND institution_id = $2
		 ORDER BY list_version DESC LIMIT 1`, listID, institutionID).Scan(
		&l.ListID, &l.ListVersion, &l.InstitutionID, &l.SignedBytes, &l.Signature, &l.KeyID, &l.RegistryLogSeq)
	if errors.Is(err, pgx.ErrNoRows) {
		return PublishedList{}, fsm.NotFound("status list %s has no published version", listID)
	}
	if err != nil {
		return PublishedList{}, fmt.Errorf("credential: read the list's latest version: %w", err)
	}
	return l, nil
}
