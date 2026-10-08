package webhook_test

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
	"ukyc/services/api-gateway/internal/webhook"
)

// institutionActor is the bank configuring its own endpoint.
var institutionActor = applier.Actor{Kind: fsm.ActorInstitution, ID: "prin_bank_admin"}

// answering is a receiver a test controls: what it says, and what it saw.
type answering struct {
	status int
	err    error
	seen   []seenCall
}

type seenCall struct {
	url     string
	body    []byte
	headers map[string]string
}

func (a *answering) Send(_ context.Context, url string, body []byte, headers map[string]string) (int, error) {
	a.seen = append(a.seen, seenCall{url: url, body: body, headers: headers})
	return a.status, a.err
}

type deliverWorld struct {
	t           *testing.T
	pool        *pgxpool.Pool
	tenant      uuid.UUID
	institution uuid.UUID
	endpoints   *webhook.Endpoints
	receiver    *answering
	deliveries  *webhook.Deliveries
	event       uuid.UUID
}

func newDeliverWorld(t *testing.T) *deliverWorld {
	t.Helper()
	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		t.Skip("Skipping webhook delivery test: set APP_DSN")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Skipf("Skipping: %v", err)
	}
	tenant, institution := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	exec := func(sql string, args ...any) {
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("exec: %v\n%s", err, sql)
		}
	}
	exec(`INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','webhook test')`, tenant)
	exec(`INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
		VALUES ($1,$2,$3,'Webhook Bank','ACTIVE','dev')`, institution, tenant, "LEI-"+institution.String())

	pad := func(p string) []byte { return []byte("webhook-" + p + "-key-0123456789abcdefghijklmnop") }
	digests, err := digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent: pad("event"), digest.PurposeAudit: pad("audit"),
		digest.PurposeIndex: pad("index"), digest.PurposeScoring: pad("scoring"),
	})
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	app, err := applier.New(pool, digests, applier.WithOutbox(outbox.Enqueuer{}))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}
	store, err := webhook.NewEndpoints(pool)
	if err != nil {
		t.Fatalf("NewEndpoints: %v", err)
	}
	endpoints := store.WithApplier(app)
	receiver := &answering{status: 200}
	deliveries, err := webhook.NewDeliveries(pool, endpoints, builder(t), receiver)
	if err != nil {
		t.Fatalf("NewDeliveries: %v", err)
	}

	// A real domain event to hang the deliveries off: the source event column
	// references domain_events, so a redelivered message writes once.
	platform, err := trust.PlatformTenant(ctx, pool)
	if err != nil {
		t.Fatalf("platform tenant: %v", err)
	}
	var event uuid.UUID
	if err := pool.QueryRow(ctx, `
		SELECT event_id FROM domain_events WHERE tenant_id = $1 ORDER BY occurred_at DESC LIMIT 1`,
		platform).Scan(&event); err != nil {
		if err := pool.QueryRow(ctx, `
			SELECT event_id FROM domain_events ORDER BY occurred_at DESC LIMIT 1`).Scan(&event); err != nil {
			t.Skipf("Skipping: no domain event to hang a delivery off (%v)", err)
		}
	}
	return &deliverWorld{t: t, pool: pool, tenant: tenant, institution: institution,
		endpoints: endpoints, receiver: receiver, deliveries: deliveries, event: event}
}

func (w *deliverWorld) register(events ...string) uuid.UUID {
	w.t.Helper()
	id, err := w.endpoints.Register(context.Background(), w.tenant, w.institution,
		"https://bank.example/ukyc/hooks", events, institutionActor, uuid.NewString())
	if err != nil {
		w.t.Fatalf("Register: %v", err)
	}
	return id
}

// A notification reaches the endpoint that asked for it, signed, and says only
// that there is something to collect.
func TestANotificationIsQueuedAndSent(t *testing.T) {
	ctx := context.Background()
	w := newDeliverWorld(t)
	w.register(webhook.EventNotice)

	n, err := w.deliveries.Queue(ctx, w.tenant, w.event, webhook.EventNotice, 2)
	if err != nil {
		t.Fatalf("Queue: %v", err)
	}
	if n != 1 {
		t.Fatalf("%d deliveries queued", n)
	}
	sent, err := w.deliveries.SendDue(ctx, []uuid.UUID{w.tenant}, 10)
	if err != nil {
		t.Fatalf("SendDue: %v", err)
	}
	if sent != 1 || len(w.receiver.seen) != 1 {
		t.Fatalf("%d sent, receiver saw %d", sent, len(w.receiver.seen))
	}
	call := w.receiver.seen[0]
	if call.headers["X-UKYC-Signature"] == "" || call.headers["X-UKYC-Nonce"] == "" {
		t.Fatalf("the request is unsigned: %v", call.headers)
	}
	// The rule, checked on what actually went over the wire.
	if err := webhook.CarriesNoPersonalData(call.body); err != nil {
		t.Fatalf("what was sent carries more than it should: %v", err)
	}
}

// An endpoint is told only about what it asked for. Treating "no events" as
// "all events" is how a misconfiguration becomes a firehose.
func TestAnEndpointHearsOnlyWhatItAskedFor(t *testing.T) {
	ctx := context.Background()
	w := newDeliverWorld(t)
	w.register(webhook.EventNotice)

	n, err := w.deliveries.Queue(ctx, w.tenant, w.event, webhook.EventChangeNotification, 1)
	if err != nil {
		t.Fatalf("Queue: %v", err)
	}
	if n != 0 {
		t.Fatalf("%d deliveries queued for an event the endpoint did not want", n)
	}
	if _, err := w.endpoints.Register(ctx, w.tenant, w.institution, "https://bank.example/none", nil, institutionActor, uuid.NewString()); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("an endpoint wanting nothing was registered: %v", err)
	}
}

// A redelivered outbox message writes nothing: an institution should not hear
// the same thing twice because the platform retried.
func TestARedeliveredEventNotifiesOnce(t *testing.T) {
	ctx := context.Background()
	w := newDeliverWorld(t)
	w.register(webhook.EventNotice)

	first, err := w.deliveries.Queue(ctx, w.tenant, w.event, webhook.EventNotice, 1)
	if err != nil {
		t.Fatalf("Queue: %v", err)
	}
	again, err := w.deliveries.Queue(ctx, w.tenant, w.event, webhook.EventNotice, 1)
	if err != nil {
		t.Fatalf("Queue again: %v", err)
	}
	if first != 1 || again != 0 {
		t.Fatalf("queued %d then %d", first, again)
	}
}

// A receiver that is down is retried with a growing delay, and eventually
// given up on — visibly, because "we tried and stopped" is a fact an operator
// needs.
func TestAFailingEndpointIsRetriedThenDeadLettered(t *testing.T) {
	ctx := context.Background()
	w := newDeliverWorld(t)
	w.register(webhook.EventNotice)
	w.receiver.status, w.receiver.err = 0, errors.New("connection refused")
	deliveries := w.deliveries.WithAttempts(3)

	if _, err := deliveries.Queue(ctx, w.tenant, w.event, webhook.EventNotice, 1); err != nil {
		t.Fatalf("Queue: %v", err)
	}
	// Each attempt schedules the next further out, so the clock has to move.
	for attempt := 1; attempt <= 3; attempt++ {
		if _, err := deliveries.SendDue(ctx, []uuid.UUID{w.tenant}, 10); err != nil {
			t.Fatalf("SendDue: %v", err)
		}
		if _, err := w.pool.Exec(ctx, `
			UPDATE webhook_deliveries SET next_attempt_at = now() - interval '1 second'
			 WHERE tenant_id = $1 AND state = 'PENDING'`, w.tenant); err != nil {
			t.Fatalf("bring the next attempt forward: %v", err)
		}
	}
	var state string
	var attempts int
	var lastError *string
	if err := w.pool.QueryRow(ctx, `
		SELECT state, attempts, last_error FROM webhook_deliveries WHERE tenant_id = $1`,
		w.tenant).Scan(&state, &attempts, &lastError); err != nil {
		t.Fatalf("read the delivery: %v", err)
	}
	if state != "DEAD_LETTERED" {
		t.Fatalf("after %d attempts the delivery is %s", attempts, state)
	}
	if lastError == nil || *lastError == "" {
		t.Fatal("a dead-lettered delivery records no reason")
	}
}

// A disabled endpoint is not sent to, and its history stays.
func TestADisabledEndpointIsNotSentTo(t *testing.T) {
	ctx := context.Background()
	w := newDeliverWorld(t)
	id := w.register(webhook.EventNotice)
	if _, err := w.deliveries.Queue(ctx, w.tenant, w.event, webhook.EventNotice, 1); err != nil {
		t.Fatalf("Queue: %v", err)
	}
	if err := w.endpoints.Disable(ctx, w.tenant, id, "INSTITUTION_REQUESTED", institutionActor, "disable-1"); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	sent, err := w.deliveries.SendDue(ctx, []uuid.UUID{w.tenant}, 10)
	if err != nil {
		t.Fatalf("SendDue: %v", err)
	}
	if sent != 0 || len(w.receiver.seen) != 0 {
		t.Fatalf("%d sent to a disabled endpoint", sent)
	}
	// The same act retried is idempotent: a client that did not see the first
	// answer must be able to ask again.
	if err := w.endpoints.Disable(ctx, w.tenant, id, "INSTITUTION_REQUESTED", institutionActor,
		"disable-1"); err != nil {
		t.Fatalf("retrying the same disable: %v", err)
	}
	// A different act is refused: disabled is terminal.
	if err := w.endpoints.Disable(ctx, w.tenant, id, "AGAIN", institutionActor,
		"disable-2"); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("disabling an already disabled endpoint: %v", err)
	}
	var state, reason string
	if err := w.pool.QueryRow(ctx, `
		SELECT state, disabled_reason FROM webhook_endpoints WHERE endpoint_id = $1`, id).Scan(&state, &reason); err != nil {
		t.Fatalf("the disabled endpoint is gone: %v", err)
	}
	if state != "DISABLED" || reason != "INSTITUTION_REQUESTED" {
		t.Fatalf("the record says %s/%s", state, reason)
	}
}

// Plain HTTP is refused: a webhook over it is a statement anyone on the path
// can read and replay.
func TestAPlainHTTPEndpointIsRefused(t *testing.T) {
	ctx := context.Background()
	w := newDeliverWorld(t)
	_, err := w.endpoints.Register(ctx, w.tenant, w.institution, "http://bank.example/hooks",
		[]string{webhook.EventNotice}, institutionActor, uuid.NewString())
	if !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("a plain HTTP endpoint was registered: %v", err)
	}
}

// An endpoint registered twice would double every notification.
func TestTheSameURLIsRegisteredOnce(t *testing.T) {
	ctx := context.Background()
	w := newDeliverWorld(t)
	w.register(webhook.EventNotice)
	_, err := w.endpoints.Register(ctx, w.tenant, w.institution, "https://bank.example/ukyc/hooks",
		[]string{webhook.EventNotice}, institutionActor, uuid.NewString())
	if !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("the same URL was registered twice: %v", err)
	}
}

// A 4xx is a failure like any other: the receiver said no, and the platform
// does not get to decide that means success.
func TestAFourHundredIsNotASuccess(t *testing.T) {
	ctx := context.Background()
	w := newDeliverWorld(t)
	w.register(webhook.EventNotice)
	w.receiver.status, w.receiver.err = 404, nil
	if _, err := w.deliveries.Queue(ctx, w.tenant, w.event, webhook.EventNotice, 1); err != nil {
		t.Fatalf("Queue: %v", err)
	}
	sent, err := w.deliveries.SendDue(ctx, []uuid.UUID{w.tenant}, 10)
	if err != nil {
		t.Fatalf("SendDue: %v", err)
	}
	if sent != 0 {
		t.Fatal("a 404 was counted as delivered")
	}
	var state string
	var status *int
	if err := w.pool.QueryRow(ctx, `
		SELECT state, last_status FROM webhook_deliveries WHERE tenant_id = $1`, w.tenant).Scan(&state, &status); err != nil {
		t.Fatalf("read: %v", err)
	}
	if state != "PENDING" || status == nil || *status != 404 {
		t.Fatalf("after a 404 the delivery is %s with status %v", state, status)
	}
}
