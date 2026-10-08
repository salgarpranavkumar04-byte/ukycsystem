package reliance

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
	"ukyc/services/api-gateway/internal/webhook"
)

// Status-notice routing (§8.4).
//
// When an issuer revokes, suspends, reinstates or supersedes a credential, the
// institutions that relied on it need to know — and the issuer must not learn
// who they are. So routing is not part of the issuer's transaction at all: it is
// a separate platform consumer of the issuer's outbox, which resolves the
// lineage through the router's own mapping and writes a notice into each
// relier's tenant, in that relier's own vocabulary. The issuer's transaction
// reads no link and receives no count.
//
// A notice is coarse on purpose: what happened, to which of the relier's links,
// and a reason class. Never the issuer's block, its subject, its credential id,
// or another relier.

// Topics the router consumes: the issuer's credential lifecycle, and the
// registry's keys.
const (
	CredentialTopic = "credential"
	SigningKeyTopic = "signing_key"
	// ConsentTopic carries the holder's own decisions about what they allowed.
	ConsentTopic = "consent"
)

// Notice types (§8.4).
const (
	NoticeUpstreamRevoked    = "UPSTREAM_CREDENTIAL_REVOKED"
	NoticeUpstreamSuspended  = "UPSTREAM_CREDENTIAL_SUSPENDED"
	NoticeUpstreamReinstated = "UPSTREAM_CREDENTIAL_REINSTATED"
	NoticeUpstreamSuperseded = "UPSTREAM_CREDENTIAL_SUPERSEDED"
	NoticeKeyCompromise      = "ISSUER_KEY_COMPROMISE_NOTICE"
	// NoticeHolderChallenged is the one notice that does not come from the
	// router: the holder of the credential a reliance rests on has said the
	// reliance is not theirs (Flow F, trigger 1). The relier is told because
	// it is the one that must stop relying and open a case; the issuer is not,
	// because who relied on its credential is still none of its business.
	NoticeHolderChallenged = "RELIANCE_CHALLENGED_BY_HOLDER"
)

// Reason classes a notice carries. They are classes, not the issuer's own
// reason codes: why an issuer revoked a credential is the issuer's business,
// and what class of thing happened is the relier's.
const (
	ClassIssuerRevoked   = "ISSUER_REVOKED"
	ClassMaterialChange  = "MATERIAL_CHANGE"
	ClassKeyCompromise   = "KEY_COMPROMISE"
	ClassIssuerOperation = "ISSUER_OPERATION"
	ClassInSuspectWindow = "IN_SUSPECT_WINDOW"
	ClassOutsideWindow   = "OUTSIDE_SUSPECT_WINDOW"
	ClassHolderChallenge = "HOLDER_CHALLENGE"
)

// The subject a notice is about, in the recipient's own vocabulary.
const subjectLink = "reliance_link"

// Router turns an issuer's events into the reliers' notices.
type Router struct {
	app     *applier.Applier
	db      DB
	links   *Links
	actorID string
	// announcer tells the relier there is something to collect. Optional: nil
	// means reliers pull, as they did in Phase 1.
	announcer Announcer
}

// NewRouter builds the consumer.
func NewRouter(app *applier.Applier, db DB, links *Links, actorID string) (*Router, error) {
	if app == nil || db == nil || links == nil {
		return nil, errors.New("reliance: the router needs an applier, a database and links")
	}
	if strings.TrimSpace(actorID) == "" {
		return nil, errors.New("reliance: the router needs a service identity")
	}
	return &Router{app: app, db: db, links: links, actorID: actorID}, nil
}

func (r *Router) service() applier.Actor { return applier.Actor{Kind: fsm.ActorService, ID: r.actorID} }

// Handlers are the outbox handlers this router registers.
func (r *Router) Handlers() map[string]outbox.Handler {
	return map[string]outbox.Handler{
		CredentialTopic: r.Credential,
		SigningKeyTopic: r.SigningKey,
		ConsentTopic:    r.Consent,
		EvidenceTopic:   r.Evidence,
	}
}

// event is one domain event, as the router reads it: what happened and to
// what. Why it happened is read from the aggregate's own history, never from
// the event's payload, so a notice's class comes from the record the issuer
// wrote rather than from whatever an event happened to carry.
type event struct {
	id          uuid.UUID
	eventType   string
	aggregateID uuid.UUID
}

func (r *Router) event(ctx context.Context, eventID uuid.UUID) (event, error) {
	e := event{id: eventID}
	err := r.db.QueryRow(ctx, `
		SELECT event_type, aggregate_id FROM domain_events WHERE event_id = $1`, eventID).
		Scan(&e.eventType, &e.aggregateID)
	if errors.Is(err, pgx.ErrNoRows) {
		return e, fsm.NotFound("event %s does not exist", eventID)
	}
	if err != nil {
		return e, fmt.Errorf("reliance: read the event to route: %w", err)
	}
	return e, nil
}

// Credential routes one credential lifecycle event.
func (r *Router) Credential(ctx context.Context, m outbox.Message) error {
	e, err := r.event(ctx, m.EventID)
	if err != nil {
		return err
	}
	notice, action := credentialNotice(e.eventType)
	if notice == "" {
		// Not an event any relier is told about — an issuance, an expiry the
		// relier already knows the date of (§8.4).
		return nil
	}
	issuer, lineage, err := r.lineageOf(ctx, e.aggregateID)
	if err != nil || lineage == uuid.Nil {
		return err
	}
	class := ClassIssuerOperation
	if notice == NoticeUpstreamRevoked {
		if class, err = r.revocationClass(ctx, e.aggregateID); err != nil {
			return err
		}
	}
	return r.notify(ctx, e, issuer, lineage, notice, class, action)
}

// credentialNotice maps an issuer's event to what a relier is told and what the
// platform does to the link by default (§8.4).
func credentialNotice(eventType string) (notice string, action fsm.Trigger) {
	switch eventType {
	case "CredentialRevoked":
		return NoticeUpstreamRevoked, TriggerSuspend
	case "CredentialSuspended":
		return NoticeUpstreamSuspended, TriggerSuspend
	case "CredentialReinstated":
		return NoticeUpstreamReinstated, TriggerReinstate
	case "CredentialSuperseded":
		// The relier may ask for a new presentation; nothing about the existing
		// reliance has been contradicted.
		return NoticeUpstreamSuperseded, ""
	}
	return "", ""
}

// revocationClass is the class a revocation belongs to, read from the issuer's
// own status history. The issuer's reason codes stay with the issuer: what
// crosses to a relier is the class of thing that happened.
func (r *Router) revocationClass(ctx context.Context, credentialID uuid.UUID) (string, error) {
	var reason string
	err := r.db.QueryRow(ctx, `
		SELECT reason_code FROM credential_status_events
		 WHERE credential_id = $1 AND status = 'REVOKED' ORDER BY seq DESC LIMIT 1`, credentialID).Scan(&reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return ClassIssuerRevoked, nil
	}
	if err != nil {
		return "", fmt.Errorf("reliance: read why the credential was revoked: %w", err)
	}
	switch {
	case strings.Contains(reason, "COMPROMISE"):
		return ClassKeyCompromise, nil
	case strings.Contains(reason, "CHANGE") || strings.Contains(reason, "SUPERSED"):
		return ClassMaterialChange, nil
	}
	return ClassIssuerRevoked, nil
}

// Consent routes a holder's withdrawal: the reliance that rested on it is kept
// and no longer relied on, and the relier is told (§24's cascade).
func (r *Router) Consent(ctx context.Context, m outbox.Message) error {
	e, err := r.event(ctx, m.EventID)
	if err != nil {
		return err
	}
	if e.eventType != "ConsentWithdrawn" {
		return nil
	}
	return r.WithdrawnConsent(ctx, e.aggregateID, e.id)
}

// SigningKey routes a key revocation: the credentials receipted in the
// compromise window are the ones a relier can no longer be sure of.
func (r *Router) SigningKey(ctx context.Context, m outbox.Message) error {
	e, err := r.event(ctx, m.EventID)
	if err != nil {
		return err
	}
	if e.eventType != "SigningKeyRevoked" {
		return nil
	}
	keyID, reason, since, err := r.revokedKey(ctx, e.aggregateID)
	if err != nil || !concernsReliers(reason) {
		return err
	}
	lineages, err := r.lineagesSignedBy(ctx, keyID)
	if err != nil {
		return err
	}
	for _, l := range lineages {
		class, action := compromiseWindow(l.logSeq, since)
		if err := r.notify(ctx, e, l.issuer, l.lineage, NoticeKeyCompromise, class, action); err != nil {
			return err
		}
	}
	return nil
}

// concernsReliers reports whether a key's withdrawal is any of a relier's
// business. A compromise is: somebody else may have signed with that key, so
// what it signed is in question. An orderly retirement or an administrative
// revocation says nothing about what the key signed while it was the issuer's,
// and a relier told about every key rotation would soon stop reading.
func concernsReliers(revocationReason string) bool {
	return revocationReason == "COMPROMISED"
}

// compromiseWindow places a credential against the compromise (§8.4). One
// receipted at or after the position the key is compromised from was signed by
// a key someone else may have held, so the reliance on it is suspended until
// the relier decides; one receipted before it was signed by the key while it
// was still the issuer's, and stands.
func compromiseWindow(receiptLogSeq, compromisedSince int64) (class string, action fsm.Trigger) {
	if receiptLogSeq >= compromisedSince {
		return ClassInSuspectWindow, TriggerSuspend
	}
	return ClassOutsideWindow, ""
}

// revokedKey reads the registry's own record of a revoked key: which key it
// was, why it was withdrawn, and — for a compromise — the position in the log
// from which its signatures are suspect.
func (r *Router) revokedKey(ctx context.Context, signingKeyID uuid.UUID) (string, string, int64, error) {
	var (
		keyID  string
		reason string
		since  *int64
	)
	err := r.db.QueryRow(ctx, `
		SELECT key_id, coalesce(revocation_reason, ''), compromised_since_log_seq
		  FROM signing_keys WHERE signing_key_id = $1`, signingKeyID).Scan(&keyID, &reason, &since)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", 0, nil
	}
	if err != nil {
		return "", "", 0, fmt.Errorf("reliance: read the revoked key: %w", err)
	}
	if since == nil {
		return keyID, reason, 0, nil
	}
	return keyID, reason, *since, nil
}

// lineageOf is the credential's issuer and lineage.
func (r *Router) lineageOf(ctx context.Context, credentialID uuid.UUID) (uuid.UUID, uuid.UUID, error) {
	var issuer, lineage uuid.UUID
	err := r.db.QueryRow(ctx, `
		SELECT institution_id, lineage_id FROM credentials WHERE credential_id = $1`, credentialID).
		Scan(&issuer, &lineage)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, uuid.Nil, fmt.Errorf("reliance: read the credential's lineage: %w", err)
	}
	return issuer, lineage, nil
}

// signedLineage is one lineage a compromised key signed, and the latest
// position in the log at which it did — the credential a relier holds now.
type signedLineage struct {
	issuer, lineage uuid.UUID
	logSeq          int64
}

func (r *Router) lineagesSignedBy(ctx context.Context, keyID string) ([]signedLineage, error) {
	rows, err := r.db.Query(ctx, `
		SELECT institution_id, lineage_id, max(receipt_log_seq) FROM credentials
		 WHERE key_id = $1 GROUP BY institution_id, lineage_id ORDER BY lineage_id`, keyID)
	if err != nil {
		return nil, fmt.Errorf("reliance: list what the key signed: %w", err)
	}
	defer rows.Close()
	var out []signedLineage
	for rows.Next() {
		var l signedLineage
		if err := rows.Scan(&l.issuer, &l.lineage, &l.logSeq); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// reached is one link a lineage reaches, and the tenant to tell.
type reached struct {
	linkID        uuid.UUID
	tenantID      uuid.UUID
	institutionID uuid.UUID
	state         State
}

// notify writes each relier's notice and applies the default action to its
// link, one unit per relier: a notice that cannot be delivered to one relier
// does not hold up another's.
func (r *Router) notify(ctx context.Context, e event, issuer, lineage uuid.UUID, notice, class string,
	action fsm.Trigger) error {
	ref, err := LineageRef(r.links.digests, issuer, lineage)
	if err != nil {
		return err
	}
	links, err := r.reach(ctx, ref)
	if err != nil {
		return err
	}
	for _, l := range links {
		if err := r.tell(ctx, e, l, notice, class, action); err != nil {
			return err
		}
	}
	return nil
}

// reach is query G4: which links a lineage reaches. Only the router runs it.
func (r *Router) reach(ctx context.Context, ref []byte) ([]reached, error) {
	rows, err := r.db.Query(ctx, `
		SELECT l.link_id, l.tenant_id, l.relier_institution_id, l.state
		  FROM reliance_routes rt JOIN reliance_links l ON l.link_id = rt.link_id
		 WHERE rt.issuer_lineage_ref = $1 AND rt.active
		 ORDER BY l.link_id`, ref)
	if err != nil {
		return nil, fmt.Errorf("reliance: resolve the lineage: %w", err)
	}
	defer rows.Close()
	var out []reached
	for rows.Next() {
		var l reached
		var state string
		if err := rows.Scan(&l.linkID, &l.tenantID, &l.institutionID, &state); err != nil {
			return nil, err
		}
		l.state = State(state)
		out = append(out, l)
	}
	return out, rows.Err()
}

func (r *Router) tell(ctx context.Context, e event, l reached, notice, class string, action fsm.Trigger) error {
	move := r.action(ctx, l, action)
	return r.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if move != nil {
			if err := u.Lock(ctx, LockRef(l.tenantID, l.linkID)); err != nil {
				return err
			}
		}
		if err := r.write(ctx, u, e, l, notice, class); err != nil {
			return err
		}
		if move == nil {
			return nil
		}
		err := r.links.ApplyIn(ctx, u, *move)
		if fsm.IsCode(err, fsm.CodeIllegalTransition) {
			// The link is somewhere the default action does not apply — already
			// suspended, revoked, kept for retention. The notice still stands.
			return nil
		}
		return err
	})
}

// action decides what the platform does to the link by default (§8.4), or nil
// when the notice is for the relier to act on.
func (r *Router) action(ctx context.Context, l reached, trigger fsm.Trigger) *Move {
	reason := ""
	switch trigger {
	case TriggerSuspend:
		reason = ReasonUpstreamRevoked
	case TriggerReinstate:
		// Only a link this router suspended is un-suspended by the issuer
		// changing its mind. A relier that suspended its own link, or a holder
		// who challenged it, decided something the issuer cannot undo.
		last, err := r.links.LatestSuspension(ctx, l.linkID)
		if err != nil || (last != ReasonUpstreamRevoked && last != ReasonUpstreamSuspended) {
			return nil
		}
		reason = ReasonUpstreamCleared
	default:
		return nil
	}
	return &Move{
		TenantID: l.tenantID, InstitutionID: l.institutionID, LinkID: l.linkID, Trigger: trigger,
		Actor: r.service(), Reason: reason, CommandID: fmt.Sprintf("reliance-router:%s:%s", l.linkID, trigger),
	}
}

// write appends the relier's notice. A redelivered message writes nothing new:
// the notice names the event it came from.
// Announcer tells an institution that something is waiting (P2.3). It is
// optional: a deployment with no webhooks configured passes nil and reliers
// pull, as they did in Phase 1.
//
// It is called inside the unit that writes the notice, so a notification is
// never lost. What it must not do is fail the unit for a reason of its own —
// an institution that cannot be telephoned has still been told, in the sense
// that the notice is there to pull.
type Announcer interface {
	QueueIn(ctx context.Context, db webhook.DB, tenantID, sourceEventID uuid.UUID,
		eventType string, count int) (int, error)
}

// WithAnnouncer returns a router that also announces its notices.
func (r *Router) WithAnnouncer(a Announcer) *Router {
	out := *r
	out.announcer = a
	return &out
}

func (r *Router) write(ctx context.Context, u *applier.Unit, e event, l reached, notice, class string) error {
	_, err := u.Tx().Exec(ctx, `
		INSERT INTO institution_notices (notice_id, tenant_id, institution_id, notice_type, subject_type,
			subject_id, reason_class, source_event_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT ON CONSTRAINT institution_notices_once DO NOTHING`,
		uuid.Must(uuid.NewV7()), l.tenantID, l.institutionID, notice, subjectLink, l.linkID, class, e.id)
	if err != nil {
		return fmt.Errorf("reliance: write the notice: %w", err)
	}
	if r.announcer == nil {
		return nil
	}
	// The announcement says a notice is waiting, and nothing about it — not
	// its type, not its class, not whose it is. §8.4's coarseness would be
	// undone by a webhook that said more than the notice does.
	if _, err := r.announcer.QueueIn(ctx, u.Tx(), l.tenantID, e.id, webhook.EventNotice, 1); err != nil {
		return fmt.Errorf("reliance: announce the notice: %w", err)
	}
	return nil
}
