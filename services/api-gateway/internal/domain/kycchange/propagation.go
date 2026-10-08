package kycchange

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

// Impact analysis (§E's first rows, §G.1): which institutions relied on what
// changed, and which of them is told.
//
// This is the platform's half, in the platform's tenant, and the issuer has no
// window on it. The issuer's own transaction reads no link and receives no
// count; nothing in the issuer's tenant names a dependent. That is not a
// courtesy — who else a customer banks with is not the issuer's business, and a
// system that let it find out would be a worse system than the one it replaced.
//
// Every dependent the platform considered is recorded, eligible or not, with
// the reason it was passed over. "Who was not told, and why" is a question an
// auditor will ask, and a system that records only the eligible cannot answer
// it.

// Reason codes for a dependent that is not told (§G.1).
const (
	ReasonLinkNotEligible   = "LINK_NOT_ELIGIBLE"
	ReasonRelierNotActive   = "RELIER_NOT_ACTIVE"
	ReasonConsentNotCurrent = "CONSENT_NOT_CURRENT"
	ReasonNoChangeInScope   = "NO_CHANGE_IN_SCOPE"
	ReasonNotSubscribed     = "NOT_SUBSCRIBED"
)

// DependentSource resolves a lineage to the links that rely on it. It is the
// reliance graph, and the platform is the only caller.
type DependentSource interface {
	Dependents(ctx context.Context, issuerInstitutionID, lineageID uuid.UUID) ([]reliance.Dependent, error)
}

// Propagations carries an issuer's change to the institutions that relied on
// it.
type Propagations struct {
	app      *applier.Applier
	db       DB
	links    DependentSource
	policies Policies
	platform uuid.UUID
	actorID  string
	ackIn    time.Duration
	attempts int
	// updates delivers a successor under the holder's standing permission.
	updates Updater
}

// DefaultAckWindow is how long a relier has to acknowledge before the window
// closes and it is reported as stale (OD-20).
const DefaultAckWindow = 7 * 24 * time.Hour

// NewPropagations builds the platform's consumer. platform is the platform
// tenant, whose chain the propagation is accounted for in.
func NewPropagations(app *applier.Applier, db DB, links DependentSource, policies Policies,
	platform uuid.UUID, actorID string) (*Propagations, error) {
	if app == nil || db == nil || links == nil || policies == nil {
		return nil, errors.New("kycchange: propagation needs an applier, a database, the graph and policies")
	}
	if platform == uuid.Nil || strings.TrimSpace(actorID) == "" {
		return nil, errors.New("kycchange: propagation needs the platform tenant and a service identity")
	}
	return &Propagations{app: app, db: db, links: links, policies: policies, platform: platform,
		actorID: actorID, ackIn: DefaultAckWindow, attempts: DefaultDispatchAttempts}, nil
}

// WithDispatchAttempts sets how many times a notification is offered before it
// is recorded as failed.
func (p *Propagations) WithDispatchAttempts(n int) *Propagations {
	if n > 0 {
		p.attempts = n
	}
	return p
}

// WithAckWindow sets how long a relier has to acknowledge.
func (p *Propagations) WithAckWindow(d time.Duration) *Propagations {
	if d > 0 {
		p.ackIn = d
	}
	return p
}

func (p *Propagations) service() applier.Actor {
	return applier.Actor{Kind: fsm.ActorService, ID: p.actorID}
}

// ChangeTopic carries the issuer's change, whose last event is the hand-off.
const ChangeTopic = "kyc_change"

// Handlers are the outbox handlers the platform's propagation registers: the
// issuer's hand-off, and the credential status events Sprint 1.7 already
// routes as notices.
func (p *Propagations) Handlers() map[string]outbox.Handler {
	return map[string]outbox.Handler{
		ChangeTopic:     p.Change,
		CredentialTopic: p.Status,
	}
}

// news is what one source event means for the lineage it concerns.
type news struct {
	eventID     uuid.UUID
	class       string
	issuer      uuid.UUID
	lineageID   uuid.UUID
	fromSeq     int
	toSeq       int
	material    bool
	changed     []string
	predecessor string
	// successorRetrievable is whether there is a newer credential to fetch.
	successorRetrievable bool
}

// Change starts a propagation from the issuer's hand-off (class REISSUED).
func (p *Propagations) Change(ctx context.Context, m outbox.Message) error {
	eventType, _, err := p.eventOn(ctx, m.EventID)
	if err != nil || eventType != "KYCIdentityChanged" {
		return err
	}
	payload, err := p.payload(ctx, m.EventID)
	if err != nil {
		return err
	}
	n := news{eventID: m.EventID, class: ClassReissued, successorRetrievable: true,
		fromSeq: intOf(payload["from_lineage_seq"]), toSeq: intOf(payload["to_lineage_seq"]),
		material: payload["material_change"] == true, changed: stringsOf(payload["changed_claim_names"]),
		predecessor: stringOf(payload["predecessor_status"])}
	lineage, err := uuid.Parse(stringOf(payload["lineage_id"]))
	if err != nil {
		return fmt.Errorf("kycchange: the hand-off names no lineage: %w", err)
	}
	n.lineageID = lineage
	if n.issuer, err = p.issuerOfLineage(ctx, lineage); err != nil || n.issuer == uuid.Nil {
		return err
	}
	return p.start(ctx, n)
}

// Status starts a propagation from a credential's own status changing. These
// are the classes a relier may not opt out of: what it relied on is no longer
// what it was told it was.
func (p *Propagations) Status(ctx context.Context, m outbox.Message) error {
	eventType, credentialID, err := p.eventOn(ctx, m.EventID)
	if err != nil {
		return err
	}
	class := statusClass(eventType)
	if class == "" {
		return nil
	}
	var (
		issuer, lineage uuid.UUID
		seq             int
		state           string
	)
	err = p.db.QueryRow(ctx, `
		SELECT institution_id, lineage_id, lineage_seq, state FROM credentials WHERE credential_id = $1`,
		credentialID).Scan(&issuer, &lineage, &seq, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("kycchange: read the credential whose status changed: %w", err)
	}
	return p.start(ctx, news{eventID: m.EventID, class: class, issuer: issuer, lineageID: lineage,
		fromSeq: seq, toSeq: seq, predecessor: state})
}

// statusClass maps a credential's own event to the class of news it is. A
// supersession is not one: the re-issuance that caused it is the news, and it
// carries what changed.
func statusClass(eventType string) string {
	switch eventType {
	case "CredentialRevoked":
		return ClassRevocation
	case "CredentialSuspended":
		return ClassSuspension
	case "CredentialReinstated":
		return ClassReinstatement
	}
	return ""
}

// start records the propagation and runs the impact analysis. One propagation
// per source event: a redelivered message starts nothing new.
func (p *Propagations) start(ctx context.Context, n news) error {
	id := uuid.Must(uuid.NewV7())
	var seq int
	err := p.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		res, err := applier.CreateIn(ctx, u, applier.Creation[PropagationState]{
			Machine: PropagationMachine, Table: "change_propagations", IDColumn: "propagation_id",
			ID: id, TenantID: p.platform,
			Command: applier.Command{
				Trigger: TriggerStartPropagation, Actor: p.service(),
				CommandID: "propagate:" + n.eventID.String(),
				Payload: map[string]any{"class": n.class, "lineage_id": n.lineageID.String(),
					"from_lineage_seq": n.fromSeq, "to_lineage_seq": n.toSeq},
			},
			Insert: func(ctx context.Context, tx pgx.Tx, state PropagationState) error {
				if err := tx.QueryRow(ctx, `
					SELECT coalesce(max(propagation_seq), 0) + 1 FROM change_propagations WHERE lineage_id = $1`,
					n.lineageID).Scan(&seq); err != nil {
					return fmt.Errorf("kycchange: read the lineage's propagations: %w", err)
				}
				_, err := tx.Exec(ctx, `
					INSERT INTO change_propagations (propagation_id, tenant_id, source_event_id, class,
						issuer_institution_id, lineage_id, propagation_seq, from_lineage_seq, to_lineage_seq,
						material_change, changed_claims, state)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
					id, p.platform, n.eventID, n.class, n.issuer, n.lineageID, seq, nilIfZero(n.fromSeq),
					nilIfZero(n.toSeq), n.material, orEmptyText(n.changed), string(state))
				return err
			},
		})
		if err != nil {
			return err
		}
		id = res.AggregateID
		return nil
	})
	if isUnique(err, "change_propagations_source_event_id_key") {
		// The same news, delivered again. Starting a second propagation would
		// notify every dependent twice — but the first one may have stopped
		// part-way, because the analysis or a dispatch failed after the record
		// was committed. So the redelivery takes it on from where it is.
		return p.resume(ctx, n)
	}
	if err != nil {
		return err
	}
	return p.identify(ctx, id, n)
}

// resume carries on a propagation that a redelivered message finds unfinished.
// Every step it can run is written to be run twice: the dependent rows are
// inserted on conflict, and each transition has a command of its own that
// replays as a no-op once it has landed.
func (p *Propagations) resume(ctx context.Context, n news) error {
	var (
		id    uuid.UUID
		state string
	)
	err := p.db.QueryRow(ctx, `
		SELECT propagation_id, state FROM change_propagations WHERE source_event_id = $1`,
		n.eventID).Scan(&id, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("kycchange: read the propagation this news started: %w", err)
	}
	switch PropagationState(state) {
	case PropagationAnalysing:
		return p.identify(ctx, id, n)
	case PropagationNotifying:
		return p.Dispatch(ctx, id)
	}
	// Dispatched, tracking, or finished: nothing a redelivery should touch.
	return nil
}

// identify considers every dependent of the lineage, records what it decided
// about each with the reason, and creates a notification for the eligible. The
// whole analysis is one transaction: a propagation that recorded half its
// dependents would be a record nobody could read.
func (p *Propagations) identify(ctx context.Context, propagation uuid.UUID, n news) (err error) {
	dependents, err := p.links.Dependents(ctx, n.issuer, n.lineageID)
	if err != nil {
		// Resolution failed. The propagation stays in IMPACT_ANALYSIS and the
		// message is retried; the operator's end — DEPENDENCY_RESOLUTION_FAILED
		// — is reached when the retries are spent, which the worker decides.
		return fmt.Errorf("kycchange: resolve the dependents: %w", err)
	}
	type eligible struct {
		dependent reliance.Dependent
		inScope   []string
	}
	var (
		told    []eligible
		passed  []reliance.Dependent
		reasons []string
	)
	for _, d := range dependents {
		reason, inScope := p.consider(ctx, d, n)
		if reason != "" {
			passed = append(passed, d)
			reasons = append(reasons, reason)
			continue
		}
		told = append(told, eligible{dependent: d, inScope: inScope})
	}

	err = p.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, PropagationLockRef(p.platform, propagation)); err != nil {
			return err
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[PropagationState]{
			Machine: PropagationMachine, Table: "change_propagations", IDColumn: "propagation_id",
			ID: propagation, TenantID: p.platform,
			Command: applier.Command{
				Trigger: TriggerIdentify, Actor: p.service(), CommandID: "identify:" + propagation.String(),
				// Counts, never identities: the platform's own event stream says
				// how many were considered, and the rows say which.
				Payload: map[string]any{"considered": len(dependents), "eligible": len(told)},
			},
			Effects: func(ctx context.Context, tx pgx.Tx, _ applier.Applied[PropagationState]) error {
				for i, d := range passed {
					if err := recordDependent(ctx, tx, propagation, d, false, reasons[i]); err != nil {
						return err
					}
				}
				for _, e := range told {
					if err := recordDependent(ctx, tx, propagation, e.dependent, true, ""); err != nil {
						return err
					}
				}
				return nil
			},
		})
		if err != nil {
			return err
		}
		if len(told) == 0 {
			// Nothing to tell anyone: the lineage reached no eligible
			// dependent, which is a complete propagation rather than a failed
			// one.
			_, err := applier.ApplyIn(ctx, u, applier.Change[PropagationState]{
				Machine: PropagationMachine, Table: "change_propagations", IDColumn: "propagation_id",
				ID: propagation, TenantID: p.platform,
				Command: applier.Command{Trigger: TriggerNothingToNotify, Actor: p.service(),
					CommandID: "complete:" + propagation.String(),
					Payload:   map[string]any{"eligible": 0}},
			})
			return err
		}
		_, err = applier.ApplyIn(ctx, u, applier.Change[PropagationState]{
			Machine: PropagationMachine, Table: "change_propagations", IDColumn: "propagation_id",
			ID: propagation, TenantID: p.platform,
			Command: applier.Command{Trigger: TriggerNotify, Actor: p.service(),
				CommandID: "notify:" + propagation.String(),
				Payload:   map[string]any{"notifications": len(told)}},
			Effects: func(ctx context.Context, tx pgx.Tx, _ applier.Applied[PropagationState]) error {
				for _, e := range told {
					if err := p.supersedeOlder(ctx, tx, n.lineageID, e.dependent.LinkID, propagation); err != nil {
						return err
					}
					if err := p.createNotification(ctx, tx, propagation, n, e.dependent, e.inScope); err != nil {
						return err
					}
				}
				return nil
			},
		})
		return err
	})
	if err != nil {
		return err
	}
	// Dispatching is writing the inbox the relier reads, so it follows at once.
	// It is its own transaction per notification: one relier's tenant having
	// ended does not hold up another's news.
	return p.Dispatch(ctx, propagation)
}

// consider is §G.1, condition by condition. The first unmet condition is the
// reason recorded: a dependent passed over for several reasons is passed over
// for the first one an auditor would read.
func (p *Propagations) consider(ctx context.Context, d reliance.Dependent, n news) (string, []string) {
	if !eligible(d, n.class) {
		return ReasonLinkNotEligible, nil
	}
	if !d.RelierActive {
		return ReasonRelierNotActive, nil
	}
	if !currentConsent(d.ConsentState) {
		// The holder took back the permission this reliance rested on, or it
		// ran out. The relier keeps what it has — its own retention governs
		// that — and is told nothing more about the person.
		return ReasonConsentNotCurrent, nil
	}
	pol, err := p.policies.Current(d.InstitutionID)
	if err != nil {
		// An institution whose policy cannot be read is not notified, and the
		// record says why rather than the propagation failing for everyone.
		return ReasonRelierNotActive, nil
	}
	relying, ok := pol.Relying()
	if !ok || !relying.Subscribes(n.class) {
		return ReasonNotSubscribed, nil
	}
	if n.class != ClassReissued {
		// A status class carries no claims: what changed is the credential's
		// standing, which is every dependent's business whatever it was shown.
		return "", nil
	}
	inScope := intersection(n.changed, d.DisclosedClaims)
	if len(inScope) == 0 {
		// Nothing this relier was ever shown has changed. Telling it anyway
		// would be telling it something about the customer it was not
		// disclosed.
		return ReasonNoChangeInScope, nil
	}
	return "", inScope
}

// currentConsent reports whether the consent a link's latest basis rests on
// still stands. CONSUMED is the ordinary state after a delivery — the holder
// agreed and the disclosure happened — and GRANTED is one not yet used.
// Withdrawn, revoked, expired and denied are not: the permission is gone.
func currentConsent(state string) bool {
	return state == string(consent.StateConsumed) || state == string(consent.StateGranted)
}

// eligible is §G.1's first row. An ACTIVE link is told anything. A link that is
// suspended or expired is still told that what it relied on has been revoked or
// suspended — it may need to act on that even though it is not relying right
// now.
//
// And a link the *platform itself* suspended because the issuer revoked what it
// relied on is still offered the successor. That suspension and this offer are
// two halves of one piece of news: a material change revokes the credential as
// the version is appended (§D.3), the notice router suspends the reliance by
// default (02 §8.4), and the re-issuance that follows is what lets the relier
// put it right (§C.3). A link its own relier suspended is a different matter:
// that is the relier's decision, and nothing is offered into it.
func eligible(d reliance.Dependent, class string) bool {
	switch {
	case d.State == reliance.StateActive:
		return true
	case class != ClassReissued:
		return d.State == reliance.StateSuspended || d.State == reliance.StateExpired
	case d.State == reliance.StateSuspended:
		return d.SuspensionReason == reliance.ReasonUpstreamRevoked ||
			d.SuspensionReason == reliance.ReasonUpstreamSuspended
	}
	return false
}

// recordDependent writes what the propagation decided about one dependent. The
// table is append-only: this is the record of who was not told and why.
func recordDependent(ctx context.Context, tx pgx.Tx, propagation uuid.UUID, d reliance.Dependent,
	eligible bool, reason string) error {
	var code any
	if reason != "" {
		code = reason
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO propagation_dependents (propagation_id, link_id, relier_tenant_id, eligible, reason_code)
		VALUES ($1,$2,$3,$4,$5) ON CONFLICT (propagation_id, link_id) DO NOTHING`,
		propagation, d.LinkID, d.TenantID, eligible, code); err != nil {
		return fmt.Errorf("kycchange: record a dependent: %w", err)
	}
	return nil
}

// createNotification writes one dependent's copy of the news (§G.2): class,
// sequence numbers, the predecessor's standing, the changed claim names this
// relier was actually disclosed, and whether there is a successor to fetch.
// Never a value, never another institution.
func (p *Propagations) createNotification(ctx context.Context, tx pgx.Tx, propagation uuid.UUID, n news,
	d reliance.Dependent, inScope []string) error {
	id := uuid.Must(uuid.NewV7())
	_, err := tx.Exec(ctx, `
		INSERT INTO change_notifications (notification_id, tenant_id, propagation_id, link_id, relier_tenant_id,
			relier_institution_id, class, from_lineage_seq, to_lineage_seq, predecessor_status,
			changed_claims_in_scope, successor_retrievable, state)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		ON CONFLICT (propagation_id, link_id) DO NOTHING`,
		id, p.platform, propagation, d.LinkID, d.TenantID, d.InstitutionID, n.class, nilIfZero(n.fromSeq),
		nilIfZero(n.toSeq), n.predecessor, orEmptyText(inScope), n.successorRetrievable,
		string(NotificationPending))
	if err != nil {
		return fmt.Errorf("kycchange: create a notification: %w", err)
	}
	return nil
}

// supersedeOlder retires this dependent's older unanswered notifications for
// the same lineage (§C.1 rule 3). A relier that has not acted on change 1 when
// change 2 arrives should act on change 2: it moves straight to the latest
// credential rather than applying each in turn.
func (p *Propagations) supersedeOlder(ctx context.Context, tx pgx.Tx, lineageID, linkID,
	propagation uuid.UUID) error {
	rows, err := tx.Query(ctx, `
		SELECT n.notification_id FROM change_notifications n
		  JOIN change_propagations g ON g.propagation_id = n.propagation_id
		 WHERE n.link_id = $1 AND g.lineage_id = $2 AND n.propagation_id <> $3
		   AND n.state IN ('PENDING', 'RETRY_PENDING', 'DISPATCHED', 'DELIVERED', 'EXPIRED')
		 ORDER BY n.notification_id`, linkID, lineageID, propagation)
	if err != nil {
		return fmt.Errorf("kycchange: find the older notifications: %w", err)
	}
	var older []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		older = append(older, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range older {
		if _, err := tx.Exec(ctx, `
			UPDATE change_notifications SET state = $2, version = version + 1 WHERE notification_id = $1`,
			id, string(NotificationSuperseded)); err != nil {
			return fmt.Errorf("kycchange: supersede an older notification: %w", err)
		}
	}
	return nil
}

// PropagationLockRef locks a propagation.
func PropagationLockRef(tenantID, propagationID uuid.UUID) applier.LockRef {
	return applier.LockRef{
		Ref:   applier.Ref{TenantID: tenantID, AggregateType: PropagationMachine.Name(), ID: propagationID},
		Table: "change_propagations", IDColumn: "propagation_id",
	}
}

func (p *Propagations) eventOn(ctx context.Context, eventID uuid.UUID) (string, uuid.UUID, error) {
	var (
		eventType   string
		aggregateID uuid.UUID
	)
	err := p.db.QueryRow(ctx, `SELECT event_type, aggregate_id FROM domain_events WHERE event_id = $1`,
		eventID).Scan(&eventType, &aggregateID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", uuid.Nil, fsm.NotFound("event %s does not exist", eventID)
	}
	if err != nil {
		return "", uuid.Nil, fmt.Errorf("kycchange: read the event: %w", err)
	}
	return eventType, aggregateID, nil
}

func (p *Propagations) payload(ctx context.Context, eventID uuid.UUID) (map[string]any, error) {
	var payload map[string]any
	if err := p.db.QueryRow(ctx, `SELECT payload FROM domain_events WHERE event_id = $1`, eventID).
		Scan(&payload); err != nil {
		return nil, fmt.Errorf("kycchange: read the event's payload: %w", err)
	}
	return payload, nil
}

// issuerOfLineage is the institution whose lineage it is, read from the lineage
// itself rather than from the event: the credential's own row is the record.
func (p *Propagations) issuerOfLineage(ctx context.Context, lineageID uuid.UUID) (uuid.UUID, error) {
	var issuer uuid.UUID
	err := p.db.QueryRow(ctx, `
		SELECT institution_id FROM credentials WHERE lineage_id = $1 ORDER BY lineage_seq LIMIT 1`,
		lineageID).Scan(&issuer)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("kycchange: read the lineage's issuer: %w", err)
	}
	return issuer, nil
}

func intersection(a, b []string) []string {
	var out []string
	for _, x := range a {
		if slices.Contains(b, x) && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	slices.Sort(out)
	return out
}

func intOf(v any) int {
	if f, ok := v.(float64); ok {
		return int(f)
	}
	return 0
}

func stringOf(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func stringsOf(v any) []string {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// orEmptyText is a text array Postgres will take: a nil slice is not an empty
// array to the driver, and these columns are NOT NULL.
func orEmptyText(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nilIfZero(n int) any {
	if n == 0 {
		return nil
	}
	return n
}
