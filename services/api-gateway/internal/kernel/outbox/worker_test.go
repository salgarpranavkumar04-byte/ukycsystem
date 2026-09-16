package outbox_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/kernel/outbox"
)

// quiet keeps the expected failure and dead-letter logs out of test output.
func quiet() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func pool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		dsn = os.Getenv("POSTGRES_DSN")
	}
	if dsn == "" || dsn == "postgres://dummy" {
		t.Skip("Skipping outbox test: set APP_DSN to the ukyc_app connection string")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	p, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := p.Ping(ctx); err != nil {
		p.Close()
		t.Skipf("Skipping outbox test: PostgreSQL is not reachable: %v", err)
	}
	t.Cleanup(p.Close)
	return p
}

// queue is a tenant with a topic of its own, so tests cannot see each other's
// messages however they are ordered or run in parallel.
type queue struct {
	pool     *pgxpool.Pool
	tenantID uuid.UUID
	topic    string
}

func newQueue(t *testing.T) *queue {
	t.Helper()

	p := pool(t)
	q := &queue{
		pool:     p,
		tenantID: uuid.Must(uuid.NewV7()),
		topic:    "test." + uuid.NewString(),
	}

	ctx := context.Background()
	if _, err := p.Exec(ctx,
		`INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE',$2)`,
		q.tenantID, "outbox test "+q.tenantID.String()[:8]); err != nil {
		t.Fatalf("insert tenant: %v", err)
	}
	return q
}

// enqueue writes a domain event and a matching outbox message, the way the
// applier does.
func (q *queue) enqueue(t *testing.T, n int) []uuid.UUID {
	t.Helper()

	ctx := context.Background()
	ids := make([]uuid.UUID, 0, n)

	for i := range n {
		eventID := uuid.Must(uuid.NewV7())

		tx, err := q.pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO domain_events (
				event_id, tenant_id, aggregate_type, aggregate_id, aggregate_version,
				event_type, causation_id, actor_type, actor_id, payload_hmac, hmac_key_version
			) VALUES ($1,$2,'test',$3,1,'TestHappened',$4,'SERVICE','svc_test','\x00',1)`,
			eventID, q.tenantID, uuid.Must(uuid.NewV7()), fmt.Sprintf("cmd-%s-%d", q.topic, i))
		if err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("insert event: %v", err)
		}
		if err := outbox.Enqueue(ctx, tx, q.tenantID, eventID, q.topic); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("Enqueue: %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit: %v", err)
		}
		ids = append(ids, eventID)
	}
	return ids
}

func (q *queue) worker(t *testing.T, name string, cfg outbox.Config, h outbox.Handler) *outbox.Worker {
	t.Helper()

	cfg.Name = name
	if cfg.Logger == nil {
		cfg.Logger = quiet()
	}
	w, err := outbox.NewWorker(q.pool, cfg, map[string]outbox.Handler{q.topic: h})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	return w
}

type row struct {
	attempts       int
	published      bool
	deadLettered   bool
	availableAfter bool // available_at is in the future
	lastError      string
}

func (q *queue) row(t *testing.T, eventID uuid.UUID) row {
	t.Helper()

	var (
		r         row
		published *time.Time
		dead      *time.Time
		lastErr   *string
	)
	err := q.pool.QueryRow(context.Background(), `
		SELECT attempts, published_at, dead_lettered_at, available_at > now(), last_error
		  FROM outbox WHERE event_id = $1 AND topic = $2`, eventID, q.topic).
		Scan(&r.attempts, &published, &dead, &r.availableAfter, &lastErr)
	if err != nil {
		t.Fatalf("read outbox row: %v", err)
	}
	r.published = published != nil
	r.deadLettered = dead != nil
	if lastErr != nil {
		r.lastError = *lastErr
	}
	return r
}

// ------------------------------------------------------------------- basics

func TestEnqueueAndDeliver(t *testing.T) {
	q := newQueue(t)
	ids := q.enqueue(t, 3)

	var mu sync.Mutex
	var seen []uuid.UUID
	w := q.worker(t, "consumer-a", outbox.Config{}, func(_ context.Context, m outbox.Message) error {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, m.EventID)
		return nil
	})

	n, err := w.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if n != 3 {
		t.Fatalf("handled %d messages, want 3", n)
	}
	if len(seen) != 3 {
		t.Fatalf("handler saw %d messages, want 3", len(seen))
	}
	// A single worker dispatches a batch in insertion order. Across workers
	// there is no ordering guarantee, which is why the worker sorts each batch
	// rather than relying on RETURNING, whose order is undefined.
	for i, id := range ids {
		if seen[i] != id {
			t.Fatalf("message %d was %s, want %s: claims are out of order", i, seen[i], id)
		}
	}
	for _, id := range ids {
		if r := q.row(t, id); !r.published || r.attempts != 1 {
			t.Fatalf("row for %s: published=%v attempts=%d, want true/1", id, r.published, r.attempts)
		}
	}
}

func TestEnqueueIsIdempotentPerEventAndTopic(t *testing.T) {
	// The applier re-enqueues when a command is replayed. That must not queue
	// the same work twice.
	q := newQueue(t)
	id := q.enqueue(t, 1)[0]

	ctx := context.Background()
	tx, err := q.pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := outbox.Enqueue(ctx, tx, q.tenantID, id, q.topic); err != nil {
		t.Fatalf("second Enqueue: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}

	var count int
	if err := q.pool.QueryRow(ctx,
		`SELECT count(*) FROM outbox WHERE event_id = $1`, id).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Fatalf("%d outbox rows for one event and topic, want 1", count)
	}
}

func TestOnlyHandledTopicsAreClaimed(t *testing.T) {
	// An unrouted message must wait for its own worker, not be claimed and
	// burned by one that cannot handle it.
	q := newQueue(t)
	id := q.enqueue(t, 1)[0]

	w, err := outbox.NewWorker(q.pool, outbox.Config{Name: "other-consumer", Logger: quiet()},
		map[string]outbox.Handler{
			"some.other.topic": func(context.Context, outbox.Message) error { return nil },
		})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	n, err := w.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if n != 0 {
		t.Fatalf("claimed %d messages for an unhandled topic, want 0", n)
	}
	if r := q.row(t, id); r.attempts != 0 {
		t.Fatalf("attempts is %d after an unrelated worker polled, want 0", r.attempts)
	}
}

// ------------------------------------------------------------------- retries

func TestFailureSchedulesAnExponentialRetry(t *testing.T) {
	q := newQueue(t)
	id := q.enqueue(t, 1)[0]

	w := q.worker(t, "failing-consumer", outbox.Config{}, func(context.Context, outbox.Message) error {
		return errors.New("provider unavailable")
	})

	if _, err := w.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	r := q.row(t, id)
	if r.published || r.deadLettered {
		t.Fatal("a failed message was marked published or dead-lettered")
	}
	if r.attempts != 1 {
		t.Fatalf("attempts is %d, want 1", r.attempts)
	}
	if !r.availableAfter {
		t.Fatal("a failed message is immediately available again; there is no backoff")
	}
	if r.lastError == "" {
		t.Fatal("the failure was not recorded")
	}

	// And it is not claimable while the backoff is pending.
	n, err := w.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("second RunOnce: %v", err)
	}
	if n != 0 {
		t.Fatalf("claimed %d messages during backoff, want 0", n)
	}
}

func TestMessageIsDeadLetteredAfterItsAttemptsAreExhausted(t *testing.T) {
	q := newQueue(t)
	id := q.enqueue(t, 1)[0]

	var calls atomic.Int32
	// MaxBackoff of a nanosecond keeps the retries immediately claimable, so
	// the test exercises the real retry path without waiting for real backoff.
	w := q.worker(t, "poison-consumer",
		outbox.Config{MaxAttempts: 3, MaxBackoff: time.Nanosecond},
		func(context.Context, outbox.Message) error {
			calls.Add(1)
			return errors.New("permanently broken")
		})

	for range 3 {
		if _, err := w.RunOnce(context.Background()); err != nil {
			t.Fatalf("RunOnce: %v", err)
		}
	}

	if got := calls.Load(); got != 3 {
		t.Fatalf("handler ran %d times, want 3", got)
	}

	r := q.row(t, id)
	if !r.deadLettered {
		t.Fatal("the message was not dead-lettered after exhausting its attempts")
	}
	if r.published {
		t.Fatal("a dead-lettered message was also marked published")
	}

	// It must not be claimable again.
	n, err := w.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce after dead-letter: %v", err)
	}
	if n != 0 {
		t.Fatalf("claimed %d dead-lettered messages, want 0", n)
	}

	letters, err := outbox.DeadLetters(context.Background(), q.pool, q.tenantID, 10)
	if err != nil {
		t.Fatalf("DeadLetters: %v", err)
	}
	if len(letters) != 1 || letters[0].EventID != id {
		t.Fatalf("dead-letter table holds %d rows, want 1 for %s", len(letters), id)
	}
	if letters[0].Attempts != 3 {
		t.Fatalf("dead letter records %d attempts, want 3", letters[0].Attempts)
	}
}

func TestAPanickingHandlerIsContainedAndRetried(t *testing.T) {
	q := newQueue(t)
	id := q.enqueue(t, 1)[0]

	w := q.worker(t, "panicking-consumer", outbox.Config{}, func(context.Context, outbox.Message) error {
		panic("nil map write")
	})

	if _, err := w.RunOnce(context.Background()); err != nil {
		t.Fatalf("a panicking handler took the worker down: %v", err)
	}
	if r := q.row(t, id); r.published {
		t.Fatal("a message whose handler panicked was marked published")
	}
}

// ------------------------------------------------------------------- sharing

func TestTwoWorkersNeverProcessTheSameMessage(t *testing.T) {
	q := newQueue(t)
	const messages = 60
	q.enqueue(t, messages)

	var (
		mu    sync.Mutex
		count = map[uuid.UUID]int{}
		wg    sync.WaitGroup
	)
	handler := func(_ context.Context, m outbox.Message) error {
		mu.Lock()
		count[m.EventID]++
		mu.Unlock()
		// Long enough that the workers genuinely overlap.
		time.Sleep(time.Millisecond)
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	for i := range 4 {
		w := q.worker(t, fmt.Sprintf("shared-consumer-%d", i),
			outbox.Config{Batch: 5, Poll: time.Millisecond}, handler)
		// Every worker is the same logical consumer as far as the queue is
		// concerned; distinct names keep the progress rows apart so this test
		// measures claim exclusivity and nothing else.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				n, err := w.RunOnce(ctx)
				if err != nil || n == 0 {
					return
				}
			}
		}()
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(count) != messages {
		t.Fatalf("%d distinct messages handled, want %d", len(count), messages)
	}
	for id, n := range count {
		if n != 1 {
			t.Fatalf("message %s was handled %d times: two workers claimed one row", id, n)
		}
	}
}

func TestExpiredLeaseIsReclaimed(t *testing.T) {
	// A worker that dies mid-handler must not park its messages forever.
	q := newQueue(t)
	id := q.enqueue(t, 1)[0]

	// A worker that fails cleanly releases its lease, so the crash has to be
	// simulated: a claimed row whose outcome was never recorded, with a lease
	// that has since run out.
	if _, err := q.pool.Exec(context.Background(), `
		UPDATE outbox SET attempts = attempts + 1, locked_until = now() - interval '1 second',
		                  locked_by = 'dying-consumer'
		 WHERE event_id = $1`, id); err != nil {
		t.Fatalf("simulate crashed claim: %v", err)
	}

	var handled bool
	rescuer := q.worker(t, "rescuing-consumer", outbox.Config{}, func(context.Context, outbox.Message) error {
		handled = true
		return nil
	})
	if _, err := rescuer.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if !handled {
		t.Fatal("a message with an expired lease was not reclaimed")
	}
	if r := q.row(t, id); r.attempts != 2 {
		t.Fatalf("attempts is %d after a crashed claim and a retry, want 2", r.attempts)
	}
}

func TestRedeliveryToOneConsumerDoesNotRunTheHandlerTwice(t *testing.T) {
	// At-least-once means a handler can be called again for work it finished.
	// The progress table is what turns the ordinary case into a no-op.
	q := newQueue(t)
	id := q.enqueue(t, 1)[0]

	var calls atomic.Int32
	w := q.worker(t, "idempotent-consumer", outbox.Config{}, func(context.Context, outbox.Message) error {
		calls.Add(1)
		return nil
	})

	if _, err := w.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	// Put the message back the way a crash between handling and publishing would.
	if _, err := q.pool.Exec(context.Background(),
		`UPDATE outbox SET published_at = NULL WHERE event_id = $1`, id); err != nil {
		t.Fatalf("simulate lost publish: %v", err)
	}

	if _, err := w.RunOnce(context.Background()); err != nil {
		t.Fatalf("second RunOnce: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("handler ran %d times across a redelivery, want 1", got)
	}
	if r := q.row(t, id); !r.published {
		t.Fatal("the redelivered message was not marked published")
	}
}

func TestTwoConsumersEachReceiveTheirOwnCopy(t *testing.T) {
	// Different consumers are different topics: fan-out is by topic, and the
	// progress table is keyed per consumer so one cannot suppress the other.
	q := newQueue(t)
	id := q.enqueue(t, 1)[0]

	second := "test." + uuid.NewString()
	ctx := context.Background()
	tx, err := q.pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := outbox.Enqueue(ctx, tx, q.tenantID, id, second); err != nil {
		t.Fatalf("Enqueue second topic: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}

	var a, b atomic.Int32
	w, err := outbox.NewWorker(q.pool, outbox.Config{Name: "fanout-consumer", Logger: quiet()},
		map[string]outbox.Handler{
			q.topic: func(context.Context, outbox.Message) error { a.Add(1); return nil },
			second:  func(context.Context, outbox.Message) error { b.Add(1); return nil },
		})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	if _, err := w.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if a.Load() != 1 || b.Load() != 1 {
		t.Fatalf("topic handlers ran %d and %d times, want 1 each", a.Load(), b.Load())
	}
}

// ------------------------------------------------------------------- config

func TestWorkerRejectsAnUnusableConfiguration(t *testing.T) {
	p := pool(t)
	ok := map[string]outbox.Handler{"t": func(context.Context, outbox.Message) error { return nil }}

	if _, err := outbox.NewWorker(nil, outbox.Config{Name: "x"}, ok); err == nil {
		t.Error("accepted a nil database")
	}
	if _, err := outbox.NewWorker(p, outbox.Config{}, ok); err == nil {
		t.Error("accepted a worker with no name; the name is the consumer key")
	}
	if _, err := outbox.NewWorker(p, outbox.Config{Name: "x"}, nil); err == nil {
		t.Error("accepted a worker with no handlers")
	}
	if _, err := outbox.NewWorker(p, outbox.Config{Name: "x"},
		map[string]outbox.Handler{"t": nil}); err == nil {
		t.Error("accepted a nil handler")
	}
}

func TestEnqueueRequiresATopic(t *testing.T) {
	q := newQueue(t)

	ctx := context.Background()
	tx, err := q.pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := outbox.Enqueue(ctx, tx, q.tenantID, uuid.Must(uuid.NewV7()), "  "); err == nil {
		t.Fatal("Enqueue accepted a blank topic")
	}
}

func TestRunStopsOnContextCancellation(t *testing.T) {
	q := newQueue(t)

	w := q.worker(t, "stopping-consumer", outbox.Config{Poll: time.Millisecond},
		func(context.Context, outbox.Message) error { return nil })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run returned %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop when its context was cancelled")
	}
}

// The dead-letter record is a separate table so that a purge of delivered
// outbox rows cannot erase the record that something was never delivered. That
// only holds if the table refuses mutation.
func TestDeadLetterAndProgressTablesRefuseMutation(t *testing.T) {
	q := newQueue(t)

	ctx := context.Background()
	for _, stmt := range []string{
		`UPDATE outbox_dead_letters SET attempts = 0 WHERE tenant_id = $1`,
		`DELETE FROM outbox_dead_letters WHERE tenant_id = $1`,
		`UPDATE outbox_consumer_progress SET consumer = 'forged' WHERE tenant_id = $1`,
		`DELETE FROM outbox_consumer_progress WHERE tenant_id = $1`,
	} {
		if _, err := q.pool.Exec(ctx, stmt, q.tenantID); err == nil {
			t.Errorf("the runtime role was allowed to run: %s", stmt)
		}
	}

	// The outbox itself must stay updatable: it is a work queue, not history.
	if _, err := q.pool.Exec(ctx,
		`UPDATE outbox SET last_error = NULL WHERE tenant_id = $1`, q.tenantID); err != nil {
		t.Fatalf("the runtime role cannot update the work queue: %v", err)
	}
	if _, err := q.pool.Exec(ctx,
		`DELETE FROM outbox WHERE tenant_id = $1`, q.tenantID); err == nil {
		t.Error("the runtime role was allowed to delete outbox rows")
	}
}
