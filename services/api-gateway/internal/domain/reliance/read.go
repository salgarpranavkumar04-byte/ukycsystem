package reliance

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// What a relier may ask about its own graph (§8.6): its links for its own
// block, and one of its links with the provenance behind it. There is no
// traversal and no count of anything: those are the queries the design does not
// have, and the reason it does not have them is that they would answer
// questions about other institutions' customers.

// Link is one of a relier's links as the relier reads it.
type Link struct {
	ID                  uuid.UUID
	BlockID             uuid.UUID
	IssuerInstitutionID uuid.UUID
	Type                string
	PurposeCode         string
	State               State
	ValidFrom           time.Time
	RelianceValidUntil  time.Time
	UpstreamAssurance   string
	HolderAssurance     string
	RetentionUntil      *time.Time
	CreatedAt           time.Time
}

// Basis is one presentation a link rests on, as the relier reads it: what it
// relied on and what it was told, never the issuer's own records.
type BasisRow struct {
	TransferSessionID   uuid.UUID
	ReuseSessionID      uuid.UUID
	DecisionID          uuid.UUID
	ConsentID           uuid.UUID
	AuthorizationID     uuid.UUID
	DisclosedClaims     []string
	RelierPolicyVersion string
	CreatedAt           time.Time
}

// Event is one change in a link's history.
type Event struct {
	Seq       int64
	FromState State
	ToState   State
	Reason    string
	ActorKind string
	At        time.Time
}

// Detail is a link, its provenance and its history.
type Detail struct {
	Link   Link
	Basis  []BasisRow
	Events []Event
}

// ForBlock is query G1: this institution's links for its own block. A block it
// does not own has no links, because it is not its block.
func (l *Links) ForBlock(ctx context.Context, tenantID, blockID uuid.UUID) ([]Link, error) {
	rows, err := l.db.Query(ctx, `
		SELECT link_id, relier_block_id, issuer_institution_id, link_type, purpose_code, state, valid_from,
		       reliance_valid_until, upstream_assurance, holder_verification_assurance, retention_until, created_at
		  FROM reliance_links WHERE tenant_id = $1 AND relier_block_id = $2 ORDER BY created_at, link_id`,
		tenantID, blockID)
	if err != nil {
		return nil, fmt.Errorf("reliance: list links: %w", err)
	}
	defer rows.Close()
	out := []Link{}
	for rows.Next() {
		link, err := scanLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, link)
	}
	return out, rows.Err()
}

// Get is query G2 without its provenance: one of this institution's links.
func (l *Links) Get(ctx context.Context, tenantID, linkID uuid.UUID) (Link, error) {
	row := l.db.QueryRow(ctx, `
		SELECT link_id, relier_block_id, issuer_institution_id, link_type, purpose_code, state, valid_from,
		       reliance_valid_until, upstream_assurance, holder_verification_assurance, retention_until, created_at
		  FROM reliance_links WHERE tenant_id = $1 AND link_id = $2`, tenantID, linkID)
	link, err := scanLink(row)
	if errors.Is(err, pgx.ErrNoRows) {
		// Another institution's link does not exist.
		return Link{}, fsm.NotFound("link %s does not exist", linkID)
	}
	return link, err
}

// Detail is query G2: a link with the presentations it rests on and what has
// happened to it since.
func (l *Links) Detail(ctx context.Context, tenantID, linkID uuid.UUID) (Detail, error) {
	link, err := l.Get(ctx, tenantID, linkID)
	if err != nil {
		return Detail{}, err
	}
	out := Detail{Link: link, Basis: []BasisRow{}, Events: []Event{}}

	rows, err := l.db.Query(ctx, `
		SELECT transfer_session_id, reuse_session_id, decision_id, consent_id, authorization_id, disclosed_claims,
		       relier_policy_version, created_at
		  FROM reliance_link_basis WHERE link_id = $1 ORDER BY created_at, transfer_session_id`, linkID)
	if err != nil {
		return Detail{}, fmt.Errorf("reliance: read the link's provenance: %w", err)
	}
	for rows.Next() {
		var b BasisRow
		if err := rows.Scan(&b.TransferSessionID, &b.ReuseSessionID, &b.DecisionID, &b.ConsentID, &b.AuthorizationID,
			&b.DisclosedClaims, &b.RelierPolicyVersion, &b.CreatedAt); err != nil {
			rows.Close()
			return Detail{}, err
		}
		out.Basis = append(out.Basis, b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return Detail{}, err
	}

	history, err := l.db.Query(ctx, `
		SELECT seq, from_state, to_state, reason_code, actor_kind, at
		  FROM reliance_link_events WHERE link_id = $1 ORDER BY seq`, linkID)
	if err != nil {
		return Detail{}, fmt.Errorf("reliance: read the link's history: %w", err)
	}
	defer history.Close()
	for history.Next() {
		var (
			e        Event
			from, to string
		)
		if err := history.Scan(&e.Seq, &from, &to, &e.Reason, &e.ActorKind, &e.At); err != nil {
			return Detail{}, err
		}
		e.FromState, e.ToState = State(from), State(to)
		out.Events = append(out.Events, e)
	}
	return out, history.Err()
}

// scanner is a row or a rows, so one scan serves both.
type scanner interface {
	Scan(dest ...any) error
}

func scanLink(s scanner) (Link, error) {
	var l Link
	var state string
	if err := s.Scan(&l.ID, &l.BlockID, &l.IssuerInstitutionID, &l.Type, &l.PurposeCode, &state, &l.ValidFrom,
		&l.RelianceValidUntil, &l.UpstreamAssurance, &l.HolderAssurance, &l.RetentionUntil, &l.CreatedAt); err != nil {
		return Link{}, err
	}
	l.State = State(state)
	return l, nil
}
