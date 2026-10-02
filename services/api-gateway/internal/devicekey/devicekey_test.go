package devicekey_test

import (
	"strings"
	"testing"
	"time"

	"ukyc/services/api-gateway/internal/devicekey"
	"ukyc/services/api-gateway/internal/devicekey/softauth"
)

const (
	rpID   = "localhost"
	origin = "http://localhost:8080"
)

func adapter(t *testing.T) *devicekey.Adapter {
	t.Helper()
	a, err := devicekey.New(devicekey.Config{
		Relying: devicekey.Relying{DisplayName: "uKYC", ID: rpID, Origins: []string{origin}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a
}

func lineage() []byte { return []byte("lineage-ref-0123456789abcdef") }

// The round trip: a holder enrols a passkey for their credential, and later
// proves possession of it. This is the whole point of P2.4 — a signature the
// platform cannot produce, because it has never held the key.
func TestAHolderEnrolsADeviceKeyAndLaterProvesIt(t *testing.T) {
	a := adapter(t)
	auth := softauth.New(t)

	reg, err := a.BeginRegistration(lineage(), "holder", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	if len(reg.Session) == 0 {
		t.Fatal("the challenge carries no server-side session")
	}
	// The server-side half must never be the thing handed to the browser.
	if strings.Contains(string(reg.Options), "user_id") {
		t.Fatalf("the browser options carry server state: %s", reg.Options)
	}

	stored, err := a.FinishRegistration(reg, auth.Register(reg.Options, origin, rpID))
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	if len(stored.PublicKey) == 0 || len(stored.CredentialID) == 0 {
		t.Fatalf("the stored key is incomplete: %+v", stored)
	}
	if !stored.UserVerified {
		t.Fatal("the stored key does not record that the person was verified")
	}
	// What is stored is the public half: it authenticates nobody on its own.
	private, err := auth.Key.Bytes()
	if err != nil {
		t.Fatalf("encode private key: %v", err)
	}
	if strings.Contains(string(stored.PublicKey), string(private)) {
		t.Fatal("the stored key contains private key material")
	}

	keys := []devicekey.Authenticator{stored}
	ass, err := a.BeginAssertion(lineage(), keys)
	if err != nil {
		t.Fatalf("BeginAssertion: %v", err)
	}
	got, err := a.FinishAssertion(ass, keys, auth.Assert(ass.Options, origin, rpID, lineage()))
	if err != nil {
		t.Fatalf("FinishAssertion: %v", err)
	}
	if string(got.CredentialID) != string(stored.CredentialID) {
		t.Fatal("the assertion names a different key")
	}
	if !got.UserVerified {
		t.Fatal("the assertion does not record that the person was verified")
	}
	if got.SignCount <= stored.SignCount {
		t.Fatalf("the counter went from %d to %d", stored.SignCount, got.SignCount)
	}
}

// A passkey is bound to the origin it was registered for, which is what stops
// a cloned consent page from collecting one and using it (TH-43).
func TestAnAssertionFromAnotherOriginIsRefused(t *testing.T) {
	a := adapter(t)
	auth := softauth.New(t)
	reg, err := a.BeginRegistration(lineage(), "holder", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	stored, err := a.FinishRegistration(reg, auth.Register(reg.Options, origin, rpID))
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	keys := []devicekey.Authenticator{stored}
	ass, err := a.BeginAssertion(lineage(), keys)
	if err != nil {
		t.Fatalf("BeginAssertion: %v", err)
	}
	if _, err := a.FinishAssertion(ass, keys, auth.Assert(ass.Options, "http://localhost:9999", rpID, lineage())); err == nil {
		t.Fatal("an assertion from another origin was accepted")
	}
}

// Registration from another origin is refused for the same reason.
func TestRegistrationFromAnotherOriginIsRefused(t *testing.T) {
	a := adapter(t)
	auth := softauth.New(t)
	reg, err := a.BeginRegistration(lineage(), "holder", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	if _, err := a.FinishRegistration(reg, auth.Register(reg.Options, "https://evil.example", rpID)); err == nil {
		t.Fatal("a registration from another origin was accepted")
	}
}

// A device that proves only possession — no fingerprint, face or PIN — is not
// evidence about a person. OD-25's exemption from the biometric capture rests
// on user verification, so a key without it is refused outright rather than
// stored with a flag nobody checks.
func TestAnAuthenticatorThatDidNotVerifyThePersonIsRefused(t *testing.T) {
	a := adapter(t)
	auth := softauth.New(t)
	auth.Verified = false

	reg, err := a.BeginRegistration(lineage(), "holder", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	_, err = a.FinishRegistration(reg, auth.Register(reg.Options, origin, rpID))
	if err == nil {
		t.Fatal("a key that proves only possession was registered")
	}
}

// The same rule on the *assertion*, which is the one OD-25 turns on.
//
// A key registered with user verification can still be asserted by a device
// that did not check the person this time — a phone handed over unlocked, or
// an authenticator configured to stop asking. If that were accepted, the
// exemption from the biometric capture would hand a credential to whoever is
// holding the phone, which is the attack the decision was about.
//
// Found by mutation: removing *both* the requested verification and the
// explicit check left every test passing, because nothing exercised an
// assertion from a non-verifying device.
func TestAnAssertionFromADeviceThatDidNotVerifyThePersonIsRefused(t *testing.T) {
	a := adapter(t)
	auth := softauth.New(t)

	// Registered properly, with the person verified.
	reg, _ := a.BeginRegistration(lineage(), "holder", nil)
	stored, err := a.FinishRegistration(reg, auth.Register(reg.Options, origin, rpID))
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	keys := []devicekey.Authenticator{stored}

	// And now asserting as a device that only proves it is present.
	auth.Verified = false
	ass, err := a.BeginAssertion(lineage(), keys)
	if err != nil {
		t.Fatalf("BeginAssertion: %v", err)
	}
	if _, err := a.FinishAssertion(ass, keys, auth.Assert(ass.Options, origin, rpID, lineage())); err == nil {
		t.Fatal("an assertion that proved possession only was accepted; " +
			"a stolen unlocked device would pass as the holder")
	}
}

// A challenge cannot be collected now and answered later.
func TestAnExpiredChallengeIsRefused(t *testing.T) {
	clock := time.Now()
	a, err := devicekey.New(devicekey.Config{
		Relying:      devicekey.Relying{ID: rpID, Origins: []string{origin}},
		ChallengeTTL: time.Minute,
		Now:          func() time.Time { return clock },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	auth := softauth.New(t)
	reg, err := a.BeginRegistration(lineage(), "holder", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	response := auth.Register(reg.Options, origin, rpID)
	clock = clock.Add(2 * time.Minute)
	if _, err := a.FinishRegistration(reg, response); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("an expired registration challenge was accepted: %v", err)
	}
}

// The same bound on an assertion challenge: collected now, answered later is
// refused. (The registration case above covers the other half; the mutation
// sweep found this one missing.)
func TestAnExpiredAssertionChallengeIsRefused(t *testing.T) {
	clock := time.Now()
	a, err := devicekey.New(devicekey.Config{
		Relying:      devicekey.Relying{ID: rpID, Origins: []string{origin}},
		ChallengeTTL: time.Minute,
		Now:          func() time.Time { return clock },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	auth := softauth.New(t)
	reg, _ := a.BeginRegistration(lineage(), "holder", nil)
	stored, err := a.FinishRegistration(reg, auth.Register(reg.Options, origin, rpID))
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	keys := []devicekey.Authenticator{stored}
	ass, err := a.BeginAssertion(lineage(), keys)
	if err != nil {
		t.Fatalf("BeginAssertion: %v", err)
	}
	response := auth.Assert(ass.Options, origin, rpID, lineage())
	clock = clock.Add(2 * time.Minute)
	if _, err := a.FinishAssertion(ass, keys, response); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("an expired assertion challenge was accepted: %v", err)
	}
}

// An assertion is answered once. Replaying it is refused, because the library
// binds the challenge to the session and the counter moves.
func TestAnAssertionCannotBeReplayed(t *testing.T) {
	a := adapter(t)
	auth := softauth.New(t)
	reg, _ := a.BeginRegistration(lineage(), "holder", nil)
	stored, err := a.FinishRegistration(reg, auth.Register(reg.Options, origin, rpID))
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	keys := []devicekey.Authenticator{stored}
	ass, _ := a.BeginAssertion(lineage(), keys)
	response := auth.Assert(ass.Options, origin, rpID, lineage())
	first, err := a.FinishAssertion(ass, keys, response)
	if err != nil {
		t.Fatalf("FinishAssertion: %v", err)
	}
	// The stored counter moves on, which is what makes the replay detectable.
	keys[0].SignCount = first.SignCount
	ass2, _ := a.BeginAssertion(lineage(), keys)
	if _, err := a.FinishAssertion(ass2, keys, response); err == nil {
		t.Fatal("a replayed assertion was accepted")
	}
}

// A copied authenticator shows up as a counter that went backwards, and is
// refused rather than noted: there is nothing safe to do with it.
func TestACounterThatWentBackwardsIsRefused(t *testing.T) {
	a := adapter(t)
	auth := softauth.New(t)
	reg, _ := a.BeginRegistration(lineage(), "holder", nil)
	stored, err := a.FinishRegistration(reg, auth.Register(reg.Options, origin, rpID))
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	// The platform has seen a far higher counter than this device will send,
	// which is what a clone of an older copy looks like.
	keys := []devicekey.Authenticator{stored}
	keys[0].SignCount = 9000
	ass, _ := a.BeginAssertion(lineage(), keys)
	if _, err := a.FinishAssertion(ass, keys, auth.Assert(ass.Options, origin, rpID, lineage())); err == nil {
		t.Fatal("an authenticator whose counter went backwards was accepted")
	}
}

// A lineage with no registered key is not a failure: it is the Phase 1 holder,
// verified the way Phase 1 verified them. The caller must be able to tell the
// two apart, so it has its own error.
func TestALineageWithNoDeviceKeyIsItsOwnAnswer(t *testing.T) {
	a := adapter(t)
	if _, err := a.BeginAssertion(lineage(), nil); err != devicekey.ErrNotRegistered {
		t.Fatalf("BeginAssertion with no keys: %v", err)
	}
	if _, err := a.FinishAssertion(devicekey.Challenge{}, nil, nil); err != devicekey.ErrNotRegistered {
		t.Fatalf("FinishAssertion with no keys: %v", err)
	}
}

// An insecure origin produces a passkey no browser would use, so it is refused
// at construction with a clear message rather than at runtime with a confusing
// one.
func TestAnInsecureOriginIsRefused(t *testing.T) {
	_, err := devicekey.New(devicekey.Config{
		Relying: devicekey.Relying{ID: "ukyc.example", Origins: []string{"http://ukyc.example"}},
	})
	if err == nil || !strings.Contains(err.Error(), "secure context") {
		t.Fatalf("an insecure origin was accepted: %v", err)
	}
}

// The same authenticator cannot be enrolled twice for one lineage: the
// platform would be unable to say which key answered.
func TestADeviceAlreadyRegisteredIsExcluded(t *testing.T) {
	a := adapter(t)
	auth := softauth.New(t)
	reg, _ := a.BeginRegistration(lineage(), "holder", nil)
	stored, err := a.FinishRegistration(reg, auth.Register(reg.Options, origin, rpID))
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	again, err := a.BeginRegistration(lineage(), "holder", []devicekey.Authenticator{stored})
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	if !strings.Contains(string(again.Options), softauth.B64(stored.CredentialID)) {
		t.Fatalf("the registered key is not excluded from a second enrolment: %s", again.Options)
	}
}
