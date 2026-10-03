package transfer_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// P2.2: the relier is sent the package instead of collecting it — and can still
// collect it, whatever the push does.

// scriptedSender answers each call from a list, so the retry and dead-letter
// paths are testable without a network.
type scriptedSender struct {
	mu       sync.Mutex
	statuses []int
	err      error
	bodies   [][]byte
	urls     []string
}

func (s *scriptedSender) Send(_ context.Context, url string, body []byte, _ map[string]string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bodies = append(s.bodies, append([]byte(nil), body...))
	s.urls = append(s.urls, url)
	if s.err != nil {
		return 0, s.err
	}
	if len(s.statuses) == 0 {
		return 200, nil
	}
	status := s.statuses[0]
	if len(s.statuses) > 1 {
		s.statuses = s.statuses[1:]
	}
	return status, nil
}

func (s *scriptedSender) sent() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.bodies)
}

// pushEndpoint registers the relier's endpoint for sealed packages.
func (w world) pushEndpoint(t *testing.T) {
	t.Helper()
	_, err := w.s.Webhooks.Register(context.Background(), w.relier.ID, w.relier.InstitutionID,
		"https://relier.example/packages", []string{transfer.PushEventType},
		applier.Actor{Kind: fsm.ActorInstitution, ID: "inst_relier"}, uuid.NewString())
	must(t, err)
}

// relierEncryptionKey puts an ACTIVE encryption key in the registry for the
// relier and returns its id and the private half it kept. Registration itself
// is covered in the trust package; this is about what push does with the key.
func (w world) relierEncryptionKey(t *testing.T) (string, string) {
	t.Helper()
	pub, priv, err := hpke.GenerateKey()
	must(t, err)
	raw, err := pub.MarshalBinary()
	must(t, err)
	privText, err := hpke.MarshalPrivateKey(priv)
	must(t, err)
	keyID := "relier.hpke_encryption.v1." + uuid.NewString()[:8]
	_, err = w.s.Pool.Exec(context.Background(), `
		INSERT INTO signing_keys (signing_key_id, tenant_id, institution_id, registry_id, key_id, purpose,
		                          alg, public_key, environment, state, valid_until)
		VALUES ($1, $2, $3, $4, $5, 'hpke_encryption', 'X25519', $6, 'dev', 'ACTIVE', now() + interval '30 days')`,
		uuid.New(), w.relier.ID, w.relier.InstitutionID, w.s.Registry.RegistryID(), keyID, raw)
	must(t, err)
	return keyID, privText
}

func (w world) pushes(t *testing.T, sender transfer.PushSender) *transfer.Pushes {
	t.Helper()
	p, err := transfer.NewPushes(w.deliveries(t), sender, w.s.Registry.RegistryID())
	must(t, err)
	return p
}

func (w world) pushState(t *testing.T, transferID uuid.UUID) (state string, attempts int) {
	t.Helper()
	must(t, w.s.Pool.QueryRow(context.Background(), `
		SELECT x.state, x.attempts FROM delivery_pushes x
		  JOIN deliveries d ON d.delivery_id = x.delivery_id
		 WHERE d.transfer_session_id = $1`, transferID).Scan(&state, &attempts))
	return state, attempts
}

// The package the relier is sent opens with the key only it holds, and carries
// what it was authorized to receive.
func TestAPushedPackageOpensWithTheReliersOwnKey(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	w.pushEndpoint(t)
	keyID, privText := w.relierEncryptionKey(t)
	transferID := w.available(t, "pushed-"+uuid.NewString()[:8])

	sender := &scriptedSender{}
	p := w.pushes(t, sender)
	queued, err := p.Queue(ctx, transferID)
	must(t, err)
	if !queued {
		t.Fatal("a delivery with an endpoint and a key was not queued for push")
	}
	n, err := p.PushDue(ctx, nil, 10)
	must(t, err)
	if n != 1 || sender.sent() != 1 {
		t.Fatalf("pushed %d, sender saw %d", n, sender.sent())
	}
	if sender.urls[0] != "https://relier.example/packages" {
		t.Fatalf("sent to %s", sender.urls[0])
	}

	var pkg hpke.Package
	must(t, json.Unmarshal(sender.bodies[0], &pkg))
	if pkg.RecipientKeyID != keyID {
		t.Fatalf("sealed to %s, want %s", pkg.RecipientKeyID, keyID)
	}
	priv, err := hpke.ParsePrivateKey(privText)
	must(t, err)

	// The relier recomputes the binding from what it knows, as Open requires.
	claims := w.claimNames(t, transferID)
	out, err := hpke.Open(priv, pkg, w.relier.InstitutionID.String(), keyID, hpke.Binding{
		PresentationID: transferID.String(), AuthorizationID: w.authorizationOf(t, transferID),
		DisclosedClaimNames: claims,
	})
	must(t, err)
	var delivered []transfer.Claim
	must(t, json.Unmarshal(out, &delivered))
	if len(delivered) == 0 {
		t.Fatal("the pushed package carried no claims")
	}

	if state, _ := w.pushState(t, transferID); state != "DELIVERED" {
		t.Fatalf("the push is %s", state)
	}
	// A push is an optimisation: the delivery has not moved, and pull works.
	if _, err := w.retrieve(t, transferID); err != nil {
		t.Fatalf("pull stopped working after a successful push: %v", err)
	}
}

// A relier whose endpoint is down is not a relier who loses its claims.
func TestAPushThatKeepsFailingDeadLettersAndPullStillWorks(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	w.pushEndpoint(t)
	w.relierEncryptionKey(t)
	transferID := w.available(t, "deadletter-"+uuid.NewString()[:8])

	sender := &scriptedSender{err: errors.New("connection refused")}
	p := w.pushes(t, sender).WithAttempts(3)
	if _, err := p.Queue(ctx, transferID); err != nil {
		t.Fatalf("%v", err)
	}
	for attempt := range 3 {
		if _, err := p.PushDue(ctx, nil, 10); err != nil {
			t.Fatalf("attempt %d: %v", attempt+1, err)
		}
		// The backoff is real; a test should not wait it out.
		if _, err := w.s.Pool.Exec(ctx, `UPDATE delivery_pushes SET next_attempt_at = now()`); err != nil {
			t.Fatalf("%v", err)
		}
	}
	state, attempts := w.pushState(t, transferID)
	if state != "DEAD_LETTERED" || attempts != 3 {
		t.Fatalf("after three failures the push is %s with %d attempts", state, attempts)
	}

	// The whole point: nothing about the delivery changed.
	if got := w.deliveryState(t, transferID); got != "AVAILABLE" {
		t.Fatalf("a dead-lettered push left the delivery %s", got)
	}
	if _, err := w.retrieve(t, transferID); err != nil {
		t.Fatalf("a dead-lettered delivery could not be pulled: %v", err)
	}
}

// Sealing opens the claims, which is an audited decryption. A retry must send
// the bytes already built, not open them again.
func TestAPackageIsSealedOnceAndResentUnchanged(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	w.pushEndpoint(t)
	w.relierEncryptionKey(t)
	transferID := w.available(t, "resent-"+uuid.NewString()[:8])

	sender := &scriptedSender{statuses: []int{500, 200}}
	p := w.pushes(t, sender)
	if _, err := p.Queue(ctx, transferID); err != nil {
		t.Fatalf("%v", err)
	}
	if _, err := p.PushDue(ctx, nil, 10); err != nil {
		t.Fatalf("%v", err)
	}
	if _, err := w.s.Pool.Exec(ctx, `UPDATE delivery_pushes SET next_attempt_at = now()`); err != nil {
		t.Fatalf("%v", err)
	}
	if _, err := p.PushDue(ctx, nil, 10); err != nil {
		t.Fatalf("%v", err)
	}
	if sender.sent() != 2 {
		t.Fatalf("the sender saw %d attempts, want 2", sender.sent())
	}
	if string(sender.bodies[0]) != string(sender.bodies[1]) {
		t.Fatal("the retry sent different bytes; the package was sealed twice")
	}
	if state, _ := w.pushState(t, transferID); state != "DELIVERED" {
		t.Fatalf("the push is %s after a successful retry", state)
	}
}

// Push is opt-in from both sides: an institution that has not asked to be
// pushed to, or has no key to be sealed to, simply collects as before.
func TestNothingIsQueuedWithoutAnEndpointAndAKey(t *testing.T) {
	ctx := context.Background()
	t.Run("no endpoint", func(t *testing.T) {
		w := newWorld(t)
		w.relierEncryptionKey(t)
		transferID := w.available(t, "nopush-"+uuid.NewString()[:8])
		queued, err := w.pushes(t, &scriptedSender{}).Queue(ctx, transferID)
		must(t, err)
		if queued {
			t.Fatal("a package was queued for an institution that never asked for one")
		}
	})
	t.Run("no encryption key", func(t *testing.T) {
		w := newWorld(t)
		w.pushEndpoint(t)
		transferID := w.available(t, "nokey-"+uuid.NewString()[:8])
		queued, err := w.pushes(t, &scriptedSender{}).Queue(ctx, transferID)
		must(t, err)
		if queued {
			t.Fatal("a package was queued with no key to seal it to")
		}
	})
}

func (w world) deliveryState(t *testing.T, transferID uuid.UUID) string {
	t.Helper()
	var state string
	must(t, w.s.Pool.QueryRow(context.Background(),
		`SELECT state FROM deliveries WHERE transfer_session_id = $1`, transferID).Scan(&state))
	return state
}

func (w world) authorizationOf(t *testing.T, transferID uuid.UUID) string {
	t.Helper()
	var id uuid.UUID
	must(t, w.s.Pool.QueryRow(context.Background(),
		`SELECT authorization_id FROM authorizations WHERE transfer_session_id = $1`, transferID).Scan(&id))
	return id.String()
}

func (w world) claimNames(t *testing.T, transferID uuid.UUID) []string {
	t.Helper()
	var names []string
	must(t, w.s.Pool.QueryRow(context.Background(),
		`SELECT disclosed_claims FROM authorizations WHERE transfer_session_id = $1`, transferID).Scan(&names))
	return names
}

// pushRows counts the push rows for one delivery.
func (w world) pushRows(t *testing.T, transferID uuid.UUID) int {
	t.Helper()
	var n int
	must(t, w.s.Pool.QueryRow(context.Background(), `
		SELECT count(*) FROM delivery_pushes x
		  JOIN deliveries d ON d.delivery_id = x.delivery_id
		 WHERE d.transfer_session_id = $1`, transferID).Scan(&n))
	return n
}

// The scan finds what a caller would have had to remember to queue, and keeps
// finding it — an institution that registers an endpoint today gets pushes for
// deliveries that were already waiting.
func TestTheScanQueuesWhatIsEligibleAndDoesNotQueueItTwice(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	transferID := w.available(t, "scan-"+uuid.NewString()[:8])
	p := w.pushes(t, &scriptedSender{})

	// Nothing to push to yet.
	if _, err := p.QueueDue(ctx, nil, 50); err != nil {
		t.Fatalf("%v", err)
	}
	if n := w.pushRows(t, transferID); n != 0 {
		t.Fatalf("%d pushes queued for a relier with no endpoint and no key", n)
	}

	// The institution configures itself afterwards.
	w.pushEndpoint(t)
	w.relierEncryptionKey(t)
	if _, err := p.QueueDue(ctx, nil, 50); err != nil {
		t.Fatalf("%v", err)
	}
	if n := w.pushRows(t, transferID); n != 1 {
		t.Fatalf("after configuring, %d pushes queued, want 1", n)
	}

	// Running again is not another push.
	if _, err := p.QueueDue(ctx, nil, 50); err != nil {
		t.Fatalf("%v", err)
	}
	if n := w.pushRows(t, transferID); n != 1 {
		t.Fatalf("a second scan queued %d pushes for one delivery", n)
	}
}

// A delivery that has already been retrieved is not pushed afterwards.
func TestTheScanLeavesDeliveriesThatAreNoLongerAvailable(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	w.pushEndpoint(t)
	w.relierEncryptionKey(t)
	transferID := w.available(t, "pulled-"+uuid.NewString()[:8])

	if _, err := w.retrieve(t, transferID); err != nil {
		t.Fatalf("%v", err)
	}
	if _, err := w.pushes(t, &scriptedSender{}).QueueDue(ctx, nil, 50); err != nil {
		t.Fatalf("%v", err)
	}
	if n := w.pushRows(t, transferID); n != 0 {
		t.Fatalf("%d pushes queued for a delivery already collected", n)
	}
}
