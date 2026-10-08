package reliance

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// What the holder can see and do about their own reliance (§8.3, query G5).
//
// The holder is the one party who may see *every* institution that received a
// given credential — they are the person it is about, and they consented to each
// one. So the consent history is theirs alone: it lists, for the lineage they
// are verified for, each consent they gave, who received it, and the link it
// produced. An institution asking the same question about another institution's
// reliance gets nothing, because no such endpoint exists.
//
// And what they can see, they can challenge: a link the holder says was not
// them is suspended, and the relier is left to look into it.

// Given is one consent the holder gave for this lineage, and what came of it.
type Given struct {
	ConsentID uuid.UUID
	// Type is what the holder permitted: TRANSFER_DISCLOSURE, the one
	// disclosure, or UPDATE_DELIVERY, the standing permission to be updated
	// (18 §G.3). A holder who gave both sees both, and can tell them apart.
	Type        string
	PurposeCode string
	State       string
	GrantedAt   *time.Time
	WithdrawnAt *time.Time
	// Recipient is the institution the holder disclosed to, by the display name
	// the registry holds — the holder chose it by name, not by identifier.
	Recipient            string
	RecipientInstitution uuid.UUID
	// LinkID is the reliance that resulted, if the recipient onboarded on it.
	LinkID    *uuid.UUID
	LinkState *State
}

// Consents is query G5: every consent this holder gave for the lineage they are
// verified for, newest first — by consent id, which is time-ordered — with the
// link each produced.
func (l *Links) Consents(ctx context.Context, lineageID uuid.UUID) ([]Given, error) {
	if lineageID == uuid.Nil {
		return nil, errors.New("reliance: a consent history is for one credential lineage")
	}
	rows, err := l.db.Query(ctx, `
		SELECT c.consent_id, c.consent_type, t.purpose_code, c.state, c.granted_at, c.withdrawn_at,
		       i.display_name, i.institution_id, b.link_id, l.state
		  FROM consents c
		  JOIN credential_transfer_sessions t ON t.transfer_session_id = c.transfer_session_id
		  JOIN institutions i ON i.institution_id = t.relying_institution_id
		  LEFT JOIN reliance_link_basis b ON b.consent_id = c.consent_id
		  LEFT JOIN reliance_links l ON l.link_id = b.link_id
		 WHERE t.credential_lineage_id = $1
		 ORDER BY c.consent_id DESC, c.consent_type`, lineageID)
	if err != nil {
		return nil, fmt.Errorf("reliance: read the holder's consents: %w", err)
	}
	defer rows.Close()
	out := []Given{}
	for rows.Next() {
		var (
			g     Given
			state *string
		)
		if err := rows.Scan(&g.ConsentID, &g.Type, &g.PurposeCode, &g.State, &g.GrantedAt, &g.WithdrawnAt,
			&g.Recipient, &g.RecipientInstitution, &g.LinkID, &state); err != nil {
			return nil, err
		}
		if state != nil {
			s := State(*state)
			g.LinkState = &s
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ReasonHolderChallenged is what a holder's challenge records.
const ReasonHolderChallenged = ReasonChallenged

// Challenge is the holder saying a link is not theirs. It suspends the link,
// and nothing more: whether the reliance was wrong is the relier's to find out,
// and the holder's word is enough to stop it being relied on meanwhile.
//
// The lineage bounds it: a holder verified for one credential can challenge the
// links that credential produced, and no others.
func (l *Links) Challenge(ctx context.Context, app *applier.Applier, lineageID, linkID uuid.UUID,
	holderID, commandID string) error {
	if lineageID == uuid.Nil || linkID == uuid.Nil || holderID == "" || commandID == "" {
		return errors.New("reliance: a challenge names the lineage, the link, the holder and a command")
	}
	tenantID, institutionID, err := l.challengeable(ctx, lineageID, linkID)
	if err != nil {
		return err
	}
	move := Move{
		TenantID: tenantID, InstitutionID: institutionID, LinkID: linkID, Trigger: TriggerSuspend,
		Actor: applier.Actor{Kind: fsm.ActorHolder, ID: holderID}, Reason: ReasonHolderChallenged,
		CommandID: commandID,
	}
	// The suspension and the relier's notice are one unit. A suspension the
	// relier was never told about would leave it relying on a link it can no
	// longer rely on, and finding out only if it happened to look.
	return app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, LockRef(tenantID, linkID)); err != nil {
			return err
		}
		if err := l.ApplyIn(ctx, u, move); err != nil {
			return err
		}
		return l.tellChallenged(ctx, u, move)
	})
}

// tellChallenged writes the relier's notice, naming the suspension's own event
// as its source so a replayed challenge writes one notice rather than two.
//
// It says the reliance was challenged by the holder and nothing more: not what
// the holder said, not which credential or lineage it was about beyond the
// relier's own link — which the relier already knows — and nothing that would
// tell the relier anything about the issuer's own records.
func (l *Links) tellChallenged(ctx context.Context, u *applier.Unit, m Move) error {
	var eventID uuid.UUID
	err := u.Tx().QueryRow(ctx, `
		SELECT event_id FROM domain_events
		 WHERE aggregate_id = $1 AND causation_id = $2
		 ORDER BY aggregate_version DESC LIMIT 1`, m.LinkID, m.CommandID).Scan(&eventID)
	if err != nil {
		return fmt.Errorf("reliance: find the challenge's own event: %w", err)
	}
	if _, err := u.Tx().Exec(ctx, `
		INSERT INTO institution_notices (notice_id, tenant_id, institution_id, notice_type, subject_type,
			subject_id, reason_class, source_event_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT ON CONSTRAINT institution_notices_once DO NOTHING`,
		uuid.Must(uuid.NewV7()), m.TenantID, m.InstitutionID, NoticeHolderChallenged, subjectLink,
		m.LinkID, ClassHolderChallenge, eventID); err != nil {
		return fmt.Errorf("reliance: write the challenge notice: %w", err)
	}
	return nil
}

// challengeable finds a link among those this lineage's consents produced. A
// link of another lineage is not found: the holder is told nothing about links
// that are not theirs to challenge.
func (l *Links) challengeable(ctx context.Context, lineageID, linkID uuid.UUID) (uuid.UUID, uuid.UUID, error) {
	var tenantID, institutionID uuid.UUID
	err := l.db.QueryRow(ctx, `
		SELECT DISTINCT l.tenant_id, l.relier_institution_id
		  FROM reliance_links l
		  JOIN reliance_link_basis b ON b.link_id = l.link_id
		  JOIN credential_transfer_sessions t ON t.transfer_session_id = b.transfer_session_id
		 WHERE l.link_id = $1 AND t.credential_lineage_id = $2`, linkID, lineageID).Scan(&tenantID, &institutionID)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, uuid.Nil, fsm.NotFound("link %s does not exist", linkID)
	}
	if err != nil {
		return uuid.Nil, uuid.Nil, fmt.Errorf("reliance: read the link to challenge: %w", err)
	}
	return tenantID, institutionID, nil
}
