package webhook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// DB is what delivery needs of the database.
type DB interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Sender sends one notification. It is an interface so a test can answer
// without a server, and so a deployment can put its own client in — timeouts
// and egress rules are an operational matter, not this package's.
type Sender interface {
	Send(ctx context.Context, url string, body []byte, headers map[string]string) (status int, err error)
}

// DefaultAttempts is how many times a notification is offered before it is
// dead-lettered. The institution can always pull, so giving up is safe; giving
// up *quietly* would not be, which is why a dead letter is a state and not a
// deletion.
const DefaultAttempts = 6

// Endpoints is an institution's registered webhook endpoints.
//
// An endpoint's life goes through the applier: registering one and disabling it
// are an institution's own configuration decisions, and somebody will need to
// account for them. See states.go for why a *delivery* does not.
type Endpoints struct {
	app *applier.Applier
	db  DB
}

// NewEndpoints builds the store. The applier may be nil only for the read-only
// use the delivery queue makes of it inside another transaction.
func NewEndpoints(db DB) (*Endpoints, error) {
	if db == nil {
		return nil, errors.New("webhook: a database is required")
	}
	return &Endpoints{db: db}, nil
}

// WithApplier returns a store that can change an endpoint's state.
func (e *Endpoints) WithApplier(app *applier.Applier) *Endpoints {
	out := *e
	out.app = app
	return &out
}

func endpointLock(tenantID, endpointID uuid.UUID) applier.LockRef {
	return applier.LockRef{
		Ref:   applier.Ref{TenantID: tenantID, AggregateType: EndpointMachine.Name(), ID: endpointID},
		Table: "webhook_endpoints", IDColumn: "endpoint_id",
	}
}

// Reason codes.
const (
	ReasonNotHTTPS      = "WEBHOOK_URL_NOT_HTTPS"
	ReasonUnknownEvent  = "WEBHOOK_EVENT_UNKNOWN"
	ReasonNoEvents      = "WEBHOOK_NO_EVENTS"
	ReasonAlreadyExists = "WEBHOOK_ALREADY_REGISTERED"
)

// Endpoint is a registered endpoint.
type Endpoint struct {
	EndpointID     uuid.UUID
	InstitutionID  uuid.UUID
	URL            string
	EventTypes     []string
	State          string
	DisabledReason string
}

// Get reads one of an institution's endpoints.
func (e *Endpoints) Get(ctx context.Context, tenantID, endpointID uuid.UUID) (Endpoint, error) {
	var ep Endpoint
	var reason *string
	err := e.db.QueryRow(ctx, `
		SELECT endpoint_id, institution_id, url, event_types, state, disabled_reason
		  FROM webhook_endpoints WHERE endpoint_id = $1 AND tenant_id = $2`,
		endpointID, tenantID).Scan(&ep.EndpointID, &ep.InstitutionID, &ep.URL, &ep.EventTypes,
		&ep.State, &reason)
	if errors.Is(err, pgx.ErrNoRows) {
		// Another institution's endpoint is not found rather than refused: the
		// query is tenant-scoped, so it never sees one that is not its own.
		return Endpoint{}, fsm.NotFound("endpoint %s does not exist", endpointID)
	}
	if err != nil {
		return Endpoint{}, fmt.Errorf("webhook: read the endpoint: %w", err)
	}
	if reason != nil {
		ep.DisabledReason = *reason
	}
	return ep, nil
}

// All lists an institution's endpoints, active and disabled: a disabled one is
// part of its own history.
func (e *Endpoints) All(ctx context.Context, tenantID uuid.UUID) ([]Endpoint, error) {
	rows, err := e.db.Query(ctx, `
		SELECT endpoint_id, institution_id, url, event_types, state, disabled_reason
		  FROM webhook_endpoints WHERE tenant_id = $1 ORDER BY created_at`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("webhook: list endpoints: %w", err)
	}
	defer rows.Close()
	out := []Endpoint{}
	for rows.Next() {
		var ep Endpoint
		var reason *string
		if err := rows.Scan(&ep.EndpointID, &ep.InstitutionID, &ep.URL, &ep.EventTypes,
			&ep.State, &reason); err != nil {
			return nil, fmt.Errorf("webhook: read an endpoint: %w", err)
		}
		if reason != nil {
			ep.DisabledReason = *reason
		}
		out = append(out, ep)
	}
	return out, rows.Err()
}

// Register adds an endpoint for an institution.
func (e *Endpoints) Register(ctx context.Context, tenantID, institutionID uuid.UUID,
	url string, eventTypes []string, actor applier.Actor, commandID string) (uuid.UUID, error) {
	if commandID == "" {
		return uuid.Nil, errors.New("webhook: registering an endpoint names its command")
	}
	if !strings.HasPrefix(url, "https://") {
		// A webhook is an authenticated statement from the platform. Over
		// plain HTTP it is a statement anyone on the path can read and replay.
		return uuid.Nil, fsm.PreconditionFailed(ReasonNotHTTPS, "a webhook endpoint is https")
	}
	if len(eventTypes) == 0 {
		// An endpoint that asked for nothing is sent nothing. Treating empty
		// as "everything" is how a misconfiguration becomes a firehose.
		return uuid.Nil, fsm.PreconditionFailed(ReasonNoEvents,
			"an endpoint names the events it wants; none means none")
	}
	for _, t := range eventTypes {
		if !Subscribable(t) {
			return uuid.Nil, fsm.PreconditionFailed(ReasonUnknownEvent,
				"%q is not an event an endpoint may ask for", t)
		}
	}
	if e.app == nil {
		return uuid.Nil, errors.New("webhook: registering an endpoint needs an applier")
	}
	id := uuid.Must(uuid.NewV7())
	err := e.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		_, err := applier.CreateIn(ctx, u, applier.Creation[EndpointState]{
			Machine: EndpointMachine, Table: "webhook_endpoints", IDColumn: "endpoint_id",
			ID: id, TenantID: tenantID, InstitutionID: &institutionID,
			Command: applier.Command{
				Trigger: TriggerRegister, Actor: actor, CommandID: commandID,
				// The events it asked for, and not the URL: an endpoint URL can
				// carry a path that identifies a customer, and an event payload
				// is somewhere a URL does not belong.
				Payload: map[string]any{"event_types": eventTypes},
			},
			Insert: func(ctx context.Context, tx pgx.Tx, state EndpointState) error {
				tag, err := tx.Exec(ctx, `
					INSERT INTO webhook_endpoints (endpoint_id, tenant_id, institution_id, url,
						event_types, state, version)
					VALUES ($1,$2,$3,$4,$5,$6,1)
					ON CONFLICT (institution_id, url) DO NOTHING`,
					id, tenantID, institutionID, url, eventTypes, string(state))
				if err != nil {
					return fmt.Errorf("webhook: register the endpoint: %w", err)
				}
				if tag.RowsAffected() == 0 {
					return fsm.PreconditionFailed(ReasonAlreadyExists,
						"this institution has already registered that URL")
				}
				return nil
			},
		})
		return err
	})
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// Disable stops an endpoint. The row stays: what an institution was told, and
// when it stopped being told, is part of reconstructing an incident.
func (e *Endpoints) Disable(ctx context.Context, tenantID, endpointID uuid.UUID, reason string,
	actor applier.Actor, commandID string) error {
	switch {
	case reason == "":
		return errors.New("webhook: disabling an endpoint records why")
	case commandID == "":
		return errors.New("webhook: disabling an endpoint names its command")
	case e.app == nil:
		return errors.New("webhook: disabling an endpoint needs an applier")
	}
	return e.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, endpointLock(tenantID, endpointID)); err != nil {
			return err
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[EndpointState]{
			Machine: EndpointMachine, Table: "webhook_endpoints", IDColumn: "endpoint_id",
			ID: endpointID, TenantID: tenantID,
			Columns: map[string]any{"disabled_at": applier.Now, "disabled_reason": reason},
			Command: applier.Command{
				Trigger: TriggerDisable, Actor: actor, CommandID: commandID,
				ReasonCodes: []string{reason}, Payload: map[string]any{"reason_code": reason},
			},
		})
		return err
	})
}

// For lists an institution's active endpoints wanting an event.
func (e *Endpoints) For(ctx context.Context, tenantID uuid.UUID, eventType string) ([]Endpoint, error) {
	rows, err := e.db.Query(ctx, `
		SELECT endpoint_id, institution_id, url, event_types, state
		  FROM webhook_endpoints
		 WHERE tenant_id = $1 AND state = 'ACTIVE' AND $2 = ANY(event_types)
		 ORDER BY created_at`, tenantID, eventType)
	if err != nil {
		return nil, fmt.Errorf("webhook: list endpoints: %w", err)
	}
	defer rows.Close()
	var out []Endpoint
	for rows.Next() {
		var ep Endpoint
		if err := rows.Scan(&ep.EndpointID, &ep.InstitutionID, &ep.URL, &ep.EventTypes, &ep.State); err != nil {
			return nil, fmt.Errorf("webhook: read an endpoint: %w", err)
		}
		out = append(out, ep)
	}
	return out, rows.Err()
}

// endpointsIn lists endpoints through a caller's handle, so a queue inside a
// transaction sees that transaction's view.
func (d *Deliveries) endpointsIn(ctx context.Context, db DB, tenantID uuid.UUID, eventType string) ([]Endpoint, error) {
	store, err := NewEndpoints(db)
	if err != nil {
		return nil, err
	}
	return store.For(ctx, tenantID, eventType)
}

// Deliveries queues and sends notifications.
type Deliveries struct {
	db        DB
	endpoints *Endpoints
	builder   *Builder
	sender    Sender
	attempts  int
	now       func() time.Time
}

// NewDeliveries builds the sender side.
func NewDeliveries(db DB, endpoints *Endpoints, builder *Builder, sender Sender) (*Deliveries, error) {
	switch {
	case db == nil:
		return nil, errors.New("webhook: a database is required")
	case endpoints == nil || builder == nil:
		return nil, errors.New("webhook: endpoints and a builder are required")
	case sender == nil:
		return nil, errors.New("webhook: a sender is required")
	}
	return &Deliveries{db: db, endpoints: endpoints, builder: builder, sender: sender,
		attempts: DefaultAttempts, now: time.Now}, nil
}

// WithAttempts bounds how many times a notification is offered.
func (d *Deliveries) WithAttempts(n int) *Deliveries {
	out := *d
	out.attempts = n
	return &out
}

// WithClock overrides the clock, for tests.
func (d *Deliveries) WithClock(now func() time.Time) *Deliveries {
	out := *d
	out.now = now
	return &out
}

// Queue writes a delivery for every endpoint of this tenant that wants the
// event. It is called from the transaction that consumes the outbox message,
// so a notification is never lost — and never sent from inside it, so a
// webhook cannot be the reason a state change rolls back.
func (d *Deliveries) Queue(ctx context.Context, tenantID, sourceEventID uuid.UUID,
	eventType string, count int) (int, error) {
	return d.QueueIn(ctx, d.db, tenantID, sourceEventID, eventType, count)
}

// QueueIn is Queue inside a caller's transaction, which is how the router uses
// it: the webhook is written in the same transaction that consumed the event,
// so a notification is never lost — and the *sending* happens later, from a
// worker, so a webhook can never be the reason a state change rolls back.
func (d *Deliveries) QueueIn(ctx context.Context, db DB, tenantID, sourceEventID uuid.UUID,
	eventType string, count int) (int, error) {
	endpoints, err := d.endpointsIn(ctx, db, tenantID, eventType)
	if err != nil {
		return 0, err
	}
	queued := 0
	for _, ep := range endpoints {
		signed, err := d.builder.Build(eventType, ep.InstitutionID, count)
		if err != nil {
			return queued, err
		}
		tag, err := db.Exec(ctx, `
			INSERT INTO webhook_deliveries (delivery_id, tenant_id, endpoint_id, event_type,
				source_event_id, body, signature, nonce, state)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'PENDING')
			ON CONFLICT (endpoint_id, source_event_id) DO NOTHING`,
			uuid.Must(uuid.NewV7()), tenantID, ep.EndpointID, eventType, sourceEventID,
			signed.Body, signed.Signature, signed.Nonce)
		if err != nil {
			return queued, fmt.Errorf("webhook: queue the delivery: %w", err)
		}
		// A redelivered outbox message writes nothing: an institution should
		// not hear the same thing twice because the platform retried.
		queued += int(tag.RowsAffected())
	}
	return queued, nil
}

// SendDue offers the notifications that are due, one attempt each.
//
// tenants bounds which tenants' deliveries are offered, as the gateway's other
// sweeps are bounded. A shared development database holds other tests' rows,
// and a sweep that took every row it found would send another test's
// notifications — which looks like a fault in whichever test is watching.
func (d *Deliveries) SendDue(ctx context.Context, tenants []uuid.UUID, limit int) (int, error) {
	if limit <= 0 {
		limit = 50
	}
	var filter any
	if len(tenants) > 0 {
		filter = tenants
	}
	rows, err := d.db.Query(ctx, `
		SELECT d.delivery_id, d.tenant_id, e.url, d.body, d.signature, d.nonce, d.attempts
		  FROM webhook_deliveries d JOIN webhook_endpoints e ON e.endpoint_id = d.endpoint_id
		 WHERE d.state = 'PENDING' AND d.next_attempt_at <= now() AND e.state = 'ACTIVE'
		   AND ($2::uuid[] IS NULL OR d.tenant_id = ANY($2::uuid[]))
		 ORDER BY d.next_attempt_at
		 LIMIT $1`, limit, filter)
	if err != nil {
		return 0, fmt.Errorf("webhook: list due deliveries: %w", err)
	}
	type due struct {
		id       uuid.UUID
		tenant   uuid.UUID
		url      string
		body     []byte
		sig      []byte
		nonce    string
		attempts int
	}
	var batch []due
	for rows.Next() {
		var x due
		if err := rows.Scan(&x.id, &x.tenant, &x.url, &x.body, &x.sig, &x.nonce, &x.attempts); err != nil {
			rows.Close()
			return 0, fmt.Errorf("webhook: read a due delivery: %w", err)
		}
		batch = append(batch, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	sent := 0
	for _, x := range batch {
		signed := Signed{NotificationID: x.id, Body: x.body, Signature: x.sig, Nonce: x.nonce}
		status, err := d.sender.Send(ctx, x.url, x.body, signed.Headers())
		switch {
		case err == nil && status >= 200 && status < 300:
			if err := d.delivered(ctx, x.id, status); err != nil {
				return sent, err
			}
			sent++
		default:
			if err := d.failed(ctx, x.id, x.attempts+1, status, err); err != nil {
				return sent, err
			}
		}
	}
	return sent, nil
}

func (d *Deliveries) delivered(ctx context.Context, id uuid.UUID, status int) error {
	if _, err := d.db.Exec(ctx, `
		UPDATE webhook_deliveries
		   SET state = 'DELIVERED', delivered_at = now(), attempts = attempts + 1,
		       last_status = $2, last_error = NULL, version = version + 1
		 WHERE delivery_id = $1 AND state = 'PENDING'`, id, status); err != nil {
		return fmt.Errorf("webhook: record the delivery: %w", err)
	}
	return nil
}

// failed records an attempt and schedules the next, or gives up.
//
// The backoff is exponential and capped. Giving up is a *state*: a
// dead-lettered notification is visible, because "we told them" and "we tried
// to tell them and stopped" are different facts and an operator needs the
// second one.
func (d *Deliveries) failed(ctx context.Context, id uuid.UUID, attempts, status int, cause error) error {
	message := ""
	if cause != nil {
		message = truncate(cause.Error(), 500)
	}
	if attempts >= d.attempts {
		if _, err := d.db.Exec(ctx, `
			UPDATE webhook_deliveries
			   SET state = 'DEAD_LETTERED', attempts = $2, last_status = $3, last_error = $4,
			       version = version + 1
			 WHERE delivery_id = $1 AND state = 'PENDING'`, id, attempts, nullable(status), message); err != nil {
			return fmt.Errorf("webhook: dead-letter the delivery: %w", err)
		}
		return nil
	}
	backoff := time.Duration(1<<uint(attempts)) * time.Second
	if backoff > time.Hour {
		backoff = time.Hour
	}
	if _, err := d.db.Exec(ctx, `
		UPDATE webhook_deliveries
		   SET attempts = $2, last_status = $3, last_error = $4,
		       next_attempt_at = now() + make_interval(secs => $5), version = version + 1
		 WHERE delivery_id = $1 AND state = 'PENDING'`,
		id, attempts, nullable(status), message, backoff.Seconds()); err != nil {
		return fmt.Errorf("webhook: schedule the next attempt: %w", err)
	}
	return nil
}

func nullable(status int) any {
	if status == 0 {
		return nil
	}
	return status
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// HTTPSender is the default sender.
type HTTPSender struct{ Client *http.Client }

// Send posts the notification.
func (h HTTPSender) Send(ctx context.Context, url string, body []byte, headers map[string]string) (int, error) {
	client := h.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("webhook: build the request: %w", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = res.Body.Close() }()
	return res.StatusCode, nil
}
