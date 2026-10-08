package holderdevice_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/devicekey"
	"ukyc/services/api-gateway/internal/devicekey/softauth"
	"ukyc/services/api-gateway/internal/domain/holderdevice"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

const (
	rpID   = "localhost"
	origin = "http://localhost:8080"
)

type world struct {
	t        *testing.T
	pool     *pgxpool.Pool
	keys     *holderdevice.Keys
	platform uuid.UUID
	lineage  uuid.UUID
	transfer uuid.UUID
}

func newWorld(t *testing.T) *world {
	t.Helper()
	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		t.Skip("Skipping holder-device test: set APP_DSN")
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
	// There is exactly one platform tenant by constraint, and these keys are
	// the platform's: the holder channel is the platform's, and no institution
	// has business reading which devices a person holds.
	platform, err := trust.PlatformTenant(ctx, pool)
	if err != nil {
		t.Fatalf("read the platform tenant: %v", err)
	}
	adapter, err := devicekey.New(devicekey.Config{
		Relying: devicekey.Relying{ID: rpID, Origins: []string{origin}},
	})
	if err != nil {
		t.Fatalf("devicekey.New: %v", err)
	}
	pad := func(p string) []byte { return []byte("holderdevice-" + p + "-key-0123456789abcdefghijklmnop") }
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
	keys, err := holderdevice.New(app, pool, adapter, platform)
	if err != nil {
		t.Fatalf("holderdevice.New: %v", err)
	}
	return &world{t: t, pool: pool, keys: keys, platform: platform,
		lineage: uuid.Must(uuid.NewV7()), transfer: uuid.Must(uuid.NewV7())}
}

// enrol runs a full registration with a software authenticator.
func (w *world) enrol(auth *softauth.Authenticator) uuid.UUID {
	w.t.Helper()
	ctx := context.Background()
	options, err := w.keys.Offer(ctx, w.transfer, w.lineage, "holder")
	if err != nil {
		w.t.Fatalf("Offer: %v", err)
	}
	id, err := w.keys.Enrol(ctx, w.transfer, w.lineage, auth.Register(options, origin, rpID))
	if err != nil {
		w.t.Fatalf("Enrol: %v", err)
	}
	return id
}

// A holder enrols a device and later proves it, and the platform's record of
// the key moves forward with each proof.
func TestAHolderEnrolsADeviceAndProvesIt(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	auth := softauth.New(t)

	id := w.enrol(auth)
	registered, err := w.keys.For(ctx, w.lineage)
	if err != nil {
		t.Fatalf("For: %v", err)
	}
	if len(registered) != 1 || registered[0].DeviceKeyID != id {
		t.Fatalf("after enrolling, the lineage has %d keys", len(registered))
	}
	if !registered[0].UserVerified {
		t.Fatal("the stored key does not record that the person was verified")
	}

	options, err := w.keys.Challenge(ctx, w.transfer, w.lineage)
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}
	proof, err := w.keys.Prove(ctx, w.transfer, w.lineage, auth.Assert(options, origin, rpID, w.lineage[:]))
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if proof.DeviceKeyID != id || !proof.UserVerified {
		t.Fatalf("the proof is %+v", proof)
	}
	// The counter moved, which is what makes a replay detectable later.
	after, err := w.keys.For(ctx, w.lineage)
	if err != nil {
		t.Fatalf("For: %v", err)
	}
	if after[0].SignCount <= registered[0].SignCount {
		t.Fatalf("the counter went from %d to %d", registered[0].SignCount, after[0].SignCount)
	}
}

// A challenge is answered once. The redemption and the read are one statement,
// so a second answer has nothing to redeem.
func TestAChallengeIsAnsweredOnce(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	auth := softauth.New(t)
	w.enrol(auth)

	options, err := w.keys.Challenge(ctx, w.transfer, w.lineage)
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}
	response := auth.Assert(options, origin, rpID, w.lineage[:])
	if _, err := w.keys.Prove(ctx, w.transfer, w.lineage, response); err != nil {
		t.Fatalf("Prove: %v", err)
	}
	_, err = w.keys.Prove(ctx, w.transfer, w.lineage, response)
	if reasonOf(err) != holderdevice.ReasonNoChallenge {
		t.Fatalf("a replayed answer: %v", err)
	}
}

// A registration challenge is not an assertion challenge. Enrolling a device
// must not be a way to pass a verification.
func TestARegistrationChallengeCannotBeAnsweredAsAProof(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	auth := softauth.New(t)
	w.enrol(auth)

	// A fresh registration challenge is outstanding...
	if _, err := w.keys.Offer(ctx, w.transfer, w.lineage, "holder"); err != nil {
		t.Fatalf("Offer: %v", err)
	}
	// ...and proving is refused, because there is no assertion challenge.
	_, err := w.keys.Prove(ctx, w.transfer, w.lineage, []byte(`{}`))
	if reasonOf(err) != holderdevice.ReasonNoChallenge {
		t.Fatalf("a registration challenge was answerable as a proof: %v", err)
	}
}

// Two outstanding challenges would let a holder answer the older one after
// seeing the newer, so issuing one retires the last.
func TestANewChallengeRetiresThePrevious(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	auth := softauth.New(t)
	w.enrol(auth)

	first, err := w.keys.Challenge(ctx, w.transfer, w.lineage)
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}
	stale := auth.Assert(first, origin, rpID, w.lineage[:])
	if _, err := w.keys.Challenge(ctx, w.transfer, w.lineage); err != nil {
		t.Fatalf("Challenge again: %v", err)
	}
	// Exactly one is live: the first was retired when the second was issued.
	if n := w.liveChallenges(); n != 1 {
		t.Fatalf("%d live assertion challenges after issuing a second", n)
	}

	// The stale answer is refused, because the session it carries is not the
	// outstanding challenge's.
	if _, err := w.keys.Prove(ctx, w.transfer, w.lineage, stale); err == nil {
		t.Fatal("an answer to a retired challenge was accepted")
	}
	// And it spent the outstanding challenge. That is deliberate: a challenge
	// answered wrongly is still answered, and leaving it live would give an
	// attacker unlimited attempts against one challenge — which is the replay
	// protection it exists to provide. The holder asks for a new one.
	if n := w.liveChallenges(); n != 0 {
		t.Fatalf("%d live challenges after an answer; a challenge is single use however it goes", n)
	}
	if _, err := w.keys.Prove(ctx, w.transfer, w.lineage, stale); reasonOf(err) != holderdevice.ReasonNoChallenge {
		t.Fatalf("a second attempt found a challenge to spend: %v", err)
	}
}

// A lineage with no device is its own answer, so the caller can tell "this
// holder has no device" from "this holder failed".
func TestALineageWithNoDeviceSaysSo(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	if _, err := w.keys.Challenge(ctx, w.transfer, w.lineage); reasonOf(err) != holderdevice.ReasonNoDeviceKey {
		t.Fatalf("Challenge with no device: %v", err)
	}
	if _, err := w.keys.Prove(ctx, w.transfer, w.lineage, nil); reasonOf(err) != holderdevice.ReasonNoDeviceKey {
		t.Fatalf("Prove with no device: %v", err)
	}
}

// A device is enrolled once per lineage: the platform must always be able to
// say which key answered.
func TestTheSameDeviceIsNotEnrolledTwice(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	auth := softauth.New(t)
	w.enrol(auth)

	// The adapter excludes it, so a browser would refuse; a client that
	// ignores the exclusion list is refused here.
	options, err := w.keys.Offer(ctx, w.transfer, w.lineage, "holder")
	if err != nil {
		t.Fatalf("Offer: %v", err)
	}
	_, err = w.keys.Enrol(ctx, w.transfer, w.lineage, auth.Register(options, origin, rpID))
	if reasonOf(err) != holderdevice.ReasonAlreadyEnrolled {
		t.Fatalf("the same device was enrolled twice: %v", err)
	}
	keys, err := w.keys.For(ctx, w.lineage)
	if err != nil {
		t.Fatalf("For: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("%d keys after a second enrolment", len(keys))
	}
}

// A revoked device proves nothing, and the record of it stays: what it once
// proved stays true.
func TestARevokedDeviceProvesNothingAndIsStillRecorded(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	auth := softauth.New(t)
	id := w.enrol(auth)

	holder := applier.Actor{Kind: fsm.ActorHolder, ID: "holder:test"}
	const command = "holder-lost-phone-1"
	if err := w.keys.Revoke(ctx, id, "HOLDER_REPORTED_LOST", holder, command); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := w.keys.Challenge(ctx, w.transfer, w.lineage); reasonOf(err) != holderdevice.ReasonNoDeviceKey {
		t.Fatalf("a revoked device was challenged: %v", err)
	}
	// The same act retried is idempotent — a client that did not see the first
	// answer must be able to ask again.
	if err := w.keys.Revoke(ctx, id, "HOLDER_REPORTED_LOST", holder, command); err != nil {
		t.Fatalf("retrying the same revocation: %v", err)
	}
	// A *different* act is refused: the key is already revoked, and revoked is
	// terminal.
	if err := w.keys.Revoke(ctx, id, "AGAIN", holder, "a-different-command"); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("revoking an already revoked key: %v", err)
	}
	var state, reason string
	if err := w.pool.QueryRow(ctx, `
		SELECT state, revocation_reason FROM holder_device_keys WHERE device_key_id = $1`,
		id).Scan(&state, &reason); err != nil {
		t.Fatalf("the revoked key is gone: %v", err)
	}
	if state != "REVOKED" || reason != "HOLDER_REPORTED_LOST" {
		t.Fatalf("the record says %s/%s", state, reason)
	}
}

// A device registered for one credential cannot prove another. The lineage is
// the binding, and it is also what keeps the key from being a correlator.
func TestADeviceCannotProveAnotherLineage(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	auth := softauth.New(t)
	w.enrol(auth)

	other := uuid.Must(uuid.NewV7())
	if _, err := w.keys.Challenge(ctx, w.transfer, other); reasonOf(err) != holderdevice.ReasonNoDeviceKey {
		t.Fatalf("another lineage saw this device: %v", err)
	}
	keys, err := w.keys.For(ctx, other)
	if err != nil {
		t.Fatalf("For: %v", err)
	}
	if len(keys) != 0 {
		t.Fatalf("another lineage lists %d of this holder's devices", len(keys))
	}
}

// An expired challenge is refused even though it was the outstanding one.
func TestAnExpiredChallengeIsRefused(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	auth := softauth.New(t)
	w.enrol(auth)

	options, err := w.keys.Challenge(ctx, w.transfer, w.lineage)
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}
	response := auth.Assert(options, origin, rpID, w.lineage[:])
	// The platform's clock moves past the challenge's own deadline.
	later := w.keys.WithClock(func() time.Time { return time.Now().Add(time.Hour) })
	if _, err := later.Prove(ctx, w.transfer, w.lineage, response); reasonOf(err) != holderdevice.ReasonChallengeExpired {
		t.Fatalf("an expired challenge was accepted: %v", err)
	}
}

// liveChallenges is how many assertion challenges are outstanding.
func (w *world) liveChallenges() int {
	w.t.Helper()
	var n int
	if err := w.pool.QueryRow(context.Background(), `
		SELECT count(*) FROM holder_device_challenges
		 WHERE transfer_session_id = $1 AND kind = 'ASSERTION' AND state = 'ISSUED'`,
		w.transfer).Scan(&n); err != nil {
		w.t.Fatalf("count challenges: %v", err)
	}
	return n
}

func reasonOf(err error) string {
	if err == nil {
		return ""
	}
	var e *fsm.Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return err.Error()
}

// A bound proof is a proof of *this* presentation.
//
// This is the whole point of P2.4: the platform can forge its own record of a
// presentation, but it cannot forge a signature from a key it has never held —
// and because the binding is the challenge, that signature cannot be moved to
// a different presentation either.
func TestAProofIsBoundToOnePresentation(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	auth := softauth.New(t)
	w.enrol(auth)

	receipt := sha256.Sum256([]byte("the receipt for presentation A"))
	options, err := w.keys.ChallengeFor(ctx, w.transfer, w.lineage, receipt[:])
	if err != nil {
		t.Fatalf("ChallengeFor: %v", err)
	}
	proof, err := w.keys.Prove(ctx, w.transfer, w.lineage, auth.Assert(options, origin, rpID, w.lineage[:]))
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	// What the device signed is what the caller must record against.
	if string(proof.Binding) != string(receipt[:]) {
		t.Fatalf("the proof is bound to %x, not to the receipt %x", proof.Binding, receipt[:])
	}
	if !proof.UserVerified {
		t.Fatal("the proof does not say the person was verified")
	}
}

// A proof for one presentation cannot be presented as a proof of another: the
// binding is the challenge, so the signature does not verify under a different
// one.
func TestAProofCannotBeMovedToAnotherPresentation(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	auth := softauth.New(t)
	w.enrol(auth)

	first := sha256.Sum256([]byte("the receipt for presentation A"))
	options, err := w.keys.ChallengeFor(ctx, w.transfer, w.lineage, first[:])
	if err != nil {
		t.Fatalf("ChallengeFor: %v", err)
	}
	answer := auth.Assert(options, origin, rpID, w.lineage[:])

	// A second presentation issues its own challenge, which retires the first.
	second := sha256.Sum256([]byte("the receipt for presentation B"))
	if _, err := w.keys.ChallengeFor(ctx, w.transfer, w.lineage, second[:]); err != nil {
		t.Fatalf("ChallengeFor again: %v", err)
	}
	// The holder's answer to A is refused for B.
	if _, err := w.keys.Prove(ctx, w.transfer, w.lineage, answer); err == nil {
		t.Fatal("a proof of one presentation was accepted as a proof of another")
	}
}

// A binding must be a digest. Anything shorter is refused rather than padded:
// a short challenge is a guessable one.
func TestABindingMustBeADigest(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	auth := softauth.New(t)
	w.enrol(auth)

	if _, err := w.keys.ChallengeFor(ctx, w.transfer, w.lineage, []byte("short")); err == nil {
		t.Fatal("a short binding was accepted as a challenge")
	}
}
