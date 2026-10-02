// Package devicekey is the WebAuthn adapter: registering a holder's passkey
// and checking an assertion from it (P2.4, ADR-020's `DEVICE_KEY` method).
//
// # Why this exists
//
// In Phase 1 the *platform* signs the presentation binding. Asked what stops
// uKYC itself from impersonating a customer, the honest answer was "the audit
// chain makes it detectable" — not "it is impossible". A key held by the
// holder's own device changes that answer: the platform can forge a record of
// a presentation, but it cannot produce a signature from a key it has never
// held.
//
// # What it is bound to
//
// A device key is registered against a **credential lineage** — the thing the
// holder holds — and not against a person. The platform has no person-level
// identity by design, and inventing one here would undo that. Two consequences
// follow, both deliberate:
//
//   - A holder registers once per credential lineage, and later presentations
//     of that lineage can assert with the same key.
//   - The key's identifier never leaves the platform. A relier is told that
//     the method held, not which key held it, because a key identifier shared
//     between reliers would be exactly the cross-relier correlator the reliance
//     design spends its effort avoiding.
//
// # What this package is not
//
// It performs no authorization, reads no database and decides nothing about a
// transfer. It turns protocol objects into verdicts and is kept free of the
// domain by depguard, for the same reason the verifier is: a protocol adapter
// that can reach the domain stops being checkable on its own.
package devicekey

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Relying is the relying party a passkey is registered to: the platform, named
// by the origin the holder's browser actually sees.
type Relying struct {
	// DisplayName is shown by the authenticator ("uKYC").
	DisplayName string
	// ID is the RP ID, which must be the holder page's registrable domain.
	ID string
	// Origins are the origins allowed to use it. A passkey registered for one
	// origin cannot be asserted from another, which is what stops a cloned
	// consent page from collecting one.
	Origins []string
}

// Authenticator is a registered passkey, as the platform stores it. It is the
// public half and nothing more: a stolen copy of this table authenticates
// nobody.
type Authenticator struct {
	// CredentialID is the authenticator's own handle. It stays inside the
	// platform; see the package comment.
	CredentialID []byte
	PublicKey    []byte
	// AAGUID identifies the authenticator model, which a policy may one day
	// want to restrict. It is not a person identifier.
	AAGUID []byte
	// SignCount is the authenticator's counter, kept to detect a cloned
	// authenticator replaying old assertions.
	SignCount uint32
	// UserVerified records whether the authenticator checked the person — a
	// fingerprint, a face or a PIN — rather than mere possession. OD-25 turns
	// on this: the biometric capture may be skipped only when it is true.
	UserVerified bool
	// Transports is how the key can be reached, kept so a holder with one
	// device is not asked for an impossible one.
	Transports   []string
	RegisteredAt time.Time
}

// Challenge is an outstanding registration or assertion challenge. The caller
// stores it against the holder's session; this package keeps no state.
type Challenge struct {
	// Options is the JSON to hand the browser.
	Options []byte
	// Session is the server-side half, which must be given back on finish and
	// must never reach the browser.
	Session   []byte
	ExpiresAt time.Time
}

// ErrNotRegistered is a lineage with no device key, which is not a failure: a
// holder who has not registered one is verified the way Phase 1 verified them.
var ErrNotRegistered = errors.New("devicekey: this credential has no registered device key")

// Adapter wraps the WebAuthn library.
type Adapter struct {
	web *webauthn.WebAuthn
	now func() time.Time
	ttl time.Duration
}

// Config builds an adapter.
type Config struct {
	Relying Relying
	// ChallengeTTL bounds how long a challenge may be answered; two minutes
	// when unset. A challenge that never expires is a challenge that can be
	// collected now and used later.
	ChallengeTTL time.Duration
	Now          func() time.Time
}

// New builds the adapter.
func New(cfg Config) (*Adapter, error) {
	switch {
	case strings.TrimSpace(cfg.Relying.ID) == "":
		return nil, errors.New("devicekey: a relying-party id is required")
	case len(cfg.Relying.Origins) == 0:
		return nil, errors.New("devicekey: at least one allowed origin is required")
	}
	for _, o := range cfg.Relying.Origins {
		if !strings.HasPrefix(o, "https://") && !strings.HasPrefix(o, "http://localhost") &&
			!strings.HasPrefix(o, "http://127.0.0.1") {
			// WebAuthn is only available on a secure context. Allowing a plain
			// origin would produce a passkey no browser would ever use, and a
			// confusing failure rather than a clear one.
			return nil, fmt.Errorf("devicekey: origin %q is not a secure context", o)
		}
	}
	ttl := cfg.ChallengeTTL
	if ttl == 0 {
		ttl = 2 * time.Minute
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	web, err := webauthn.New(&webauthn.Config{
		RPDisplayName: or(cfg.Relying.DisplayName, "uKYC"),
		RPID:          cfg.Relying.ID,
		RPOrigins:     cfg.Relying.Origins,
		Timeouts: webauthn.TimeoutsConfig{
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: ttl, TimeoutUVD: ttl},
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: ttl, TimeoutUVD: ttl},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("devicekey: %w", err)
	}
	return &Adapter{web: web, now: now, ttl: ttl}, nil
}

func or(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

// holder is the WebAuthn "user". It is a credential lineage, not a person: the
// handle is the lineage's own opaque reference, and the display name is
// deliberately not a name.
type holder struct {
	handle      []byte
	label       string
	credentials []webauthn.Credential
}

func (h holder) WebAuthnID() []byte                         { return h.handle }
func (h holder) WebAuthnName() string                       { return h.label }
func (h holder) WebAuthnDisplayName() string                { return h.label }
func (h holder) WebAuthnCredentials() []webauthn.Credential { return h.credentials }

// BeginRegistration starts enrolling a passkey for a credential lineage.
//
// lineageRef is the lineage's opaque reference, used as the WebAuthn user
// handle: it is already the identifier the platform uses for "the thing this
// holder holds", and it carries no person in it.
//
// Registration requires user verification — a fingerprint, a face or a PIN on
// the device — because a key that proves only possession of an unlocked phone
// is not evidence about a person, and OD-25's exemption from the biometric
// capture depends on it.
func (a *Adapter) BeginRegistration(lineageRef []byte, label string, existing []Authenticator) (Challenge, error) {
	if len(lineageRef) == 0 {
		return Challenge{}, errors.New("devicekey: a lineage reference is required")
	}
	u := holder{handle: lineageRef, label: or(label, "uKYC credential holder")}
	for _, e := range existing {
		u.credentials = append(u.credentials, e.credential())
	}

	options, session, err := a.web.BeginRegistration(u,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		// A device already registered for this lineage is excluded, so a
		// holder cannot enrol the same authenticator twice and leave the
		// platform unable to say which key answered.
		webauthn.WithExclusions(credentialDescriptors(existing)),
	)
	if err != nil {
		return Challenge{}, fmt.Errorf("devicekey: begin registration: %w", err)
	}
	return a.challenge(options, session)
}

// FinishRegistration checks the authenticator's response and returns the
// passkey to store.
func (a *Adapter) FinishRegistration(ch Challenge, response []byte) (Authenticator, error) {
	if a.now().After(ch.ExpiresAt) {
		return Authenticator{}, errors.New("devicekey: the registration challenge has expired")
	}
	session, err := decodeSession(ch.Session)
	if err != nil {
		return Authenticator{}, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return Authenticator{}, fmt.Errorf("devicekey: the registration response is malformed: %w", err)
	}
	u := holder{handle: session.UserID, label: "uKYC credential holder"}
	cred, err := a.web.CreateCredential(u, *session, parsed)
	if err != nil {
		return Authenticator{}, fmt.Errorf("devicekey: the registration was refused: %w", err)
	}
	if !cred.Flags.UserVerified {
		// Required above, and checked here: a library default or an option
		// changed later must not quietly turn this into possession alone.
		return Authenticator{}, errors.New(
			"devicekey: the authenticator did not verify the person, so the key proves possession only")
	}
	return Authenticator{
		CredentialID: cred.ID,
		PublicKey:    cred.PublicKey,
		AAGUID:       cred.Authenticator.AAGUID,
		SignCount:    cred.Authenticator.SignCount,
		UserVerified: cred.Flags.UserVerified,
		Transports:   transportNames(cred.Transport),
		RegisteredAt: a.now().UTC(),
	}, nil
}

// BeginAssertion asks a registered device to prove it is present.
func (a *Adapter) BeginAssertion(lineageRef []byte, registered []Authenticator) (Challenge, error) {
	return a.beginAssertion(lineageRef, registered, nil)
}

// BeginAssertionBoundTo asks the device to prove it is present *and* that it
// approved one particular thing.
//
// WebAuthn signs its own structure, not an arbitrary payload, so a receipt
// cannot be handed to an authenticator to sign. What can be done is to make
// the binding the challenge: the device signs over the challenge it was given,
// so a signature produced under this challenge is a signature over that
// binding and no other.
//
// This is what turns "the platform recorded that a presentation happened" into
// "the holder's own device approved *this* presentation". The platform can
// still forge its own record; it cannot forge this, because it has never held
// the key.
//
// binding is a digest. It must be a digest rather than the payload itself:
// authenticators bound the challenge's length, and a digest also keeps the
// payload — which names the audience and the claims — off the holder's device.
func (a *Adapter) BeginAssertionBoundTo(lineageRef []byte, registered []Authenticator, binding []byte) (Challenge, error) {
	if len(binding) < 32 {
		return Challenge{}, errors.New("devicekey: a binding must be at least a 32-byte digest")
	}
	return a.beginAssertion(lineageRef, registered, binding)
}

func (a *Adapter) beginAssertion(lineageRef []byte, registered []Authenticator, binding []byte) (Challenge, error) {
	if len(registered) == 0 {
		return Challenge{}, ErrNotRegistered
	}
	u := holder{handle: lineageRef, label: "uKYC credential holder"}
	for _, r := range registered {
		u.credentials = append(u.credentials, r.credential())
	}
	opts := []webauthn.LoginOption{webauthn.WithUserVerification(protocol.VerificationRequired)}
	if binding != nil {
		opts = append(opts, webauthn.WithChallenge(binding))
	}
	options, session, err := a.web.BeginLogin(u, opts...)
	if err != nil {
		return Challenge{}, fmt.Errorf("devicekey: begin assertion: %w", err)
	}
	return a.challenge(options, session)
}

// Bound reports the binding a challenge was issued for, so a caller can check
// that the thing it is about to record is the thing the holder approved.
func (ch Challenge) Bound() ([]byte, error) {
	session, err := decodeSession(ch.Session)
	if err != nil {
		return nil, err
	}
	// The library stores it base64url-encoded, as it travels to the browser.
	decoded, err := base64.RawURLEncoding.DecodeString(session.Challenge)
	if err != nil {
		return nil, fmt.Errorf("devicekey: the stored challenge is not base64url: %w", err)
	}
	return decoded, nil
}

// Assertion is what a successful proof established.
type Assertion struct {
	// CredentialID is which registered key answered. It stays inside the
	// platform.
	CredentialID []byte
	// UserVerified says the authenticator checked the person, not just that
	// the device was present.
	UserVerified bool
	// SignCount is the authenticator's new counter, to be stored.
	SignCount uint32
	// CloneWarning is the library's judgement that the counter went backwards,
	// which is what a copied authenticator looks like.
	CloneWarning bool
	At           time.Time
}

// FinishAssertion checks a proof against the keys registered for this lineage.
//
// A clone warning is refused rather than noted: a counter that went backwards
// means either a copied authenticator or a replayed assertion, and neither is
// something to accept and mention in a log.
func (a *Adapter) FinishAssertion(ch Challenge, registered []Authenticator, response []byte) (Assertion, error) {
	if len(registered) == 0 {
		return Assertion{}, ErrNotRegistered
	}
	if a.now().After(ch.ExpiresAt) {
		return Assertion{}, errors.New("devicekey: the assertion challenge has expired")
	}
	session, err := decodeSession(ch.Session)
	if err != nil {
		return Assertion{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return Assertion{}, fmt.Errorf("devicekey: the assertion response is malformed: %w", err)
	}
	u := holder{handle: session.UserID, label: "uKYC credential holder"}
	for _, r := range registered {
		u.credentials = append(u.credentials, r.credential())
	}
	cred, err := a.web.ValidateLogin(u, *session, parsed)
	if err != nil {
		return Assertion{}, fmt.Errorf("devicekey: the assertion was refused: %w", err)
	}
	if cred.Authenticator.CloneWarning {
		return Assertion{}, errors.New(
			"devicekey: the authenticator's counter went backwards, which is a copied device or a replay")
	}
	if !cred.Flags.UserVerified {
		return Assertion{}, errors.New(
			"devicekey: the authenticator did not verify the person, so the proof is of possession only")
	}
	return Assertion{
		CredentialID: cred.ID,
		UserVerified: cred.Flags.UserVerified,
		SignCount:    cred.Authenticator.SignCount,
		CloneWarning: cred.Authenticator.CloneWarning,
		At:           a.now().UTC(),
	}, nil
}

func (a *Adapter) challenge(options any, session *webauthn.SessionData) (Challenge, error) {
	encodedOptions, err := json.Marshal(options)
	if err != nil {
		return Challenge{}, fmt.Errorf("devicekey: encode the options: %w", err)
	}
	encodedSession, err := json.Marshal(session)
	if err != nil {
		return Challenge{}, fmt.Errorf("devicekey: encode the session: %w", err)
	}
	return Challenge{
		Options:   encodedOptions,
		Session:   encodedSession,
		ExpiresAt: a.now().UTC().Add(a.ttl),
	}, nil
}

func decodeSession(raw []byte) (*webauthn.SessionData, error) {
	if len(raw) == 0 {
		return nil, errors.New("devicekey: the challenge carries no session")
	}
	var s webauthn.SessionData
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("devicekey: decode the session: %w", err)
	}
	return &s, nil
}

func (e Authenticator) credential() webauthn.Credential {
	c := webauthn.Credential{ID: e.CredentialID, PublicKey: e.PublicKey}
	c.Authenticator.AAGUID = e.AAGUID
	c.Authenticator.SignCount = e.SignCount
	c.Flags.UserVerified = e.UserVerified
	for _, t := range e.Transports {
		c.Transport = append(c.Transport, protocol.AuthenticatorTransport(t))
	}
	return c
}

func credentialDescriptors(existing []Authenticator) []protocol.CredentialDescriptor {
	out := make([]protocol.CredentialDescriptor, 0, len(existing))
	for _, e := range existing {
		out = append(out, protocol.CredentialDescriptor{
			Type:         protocol.PublicKeyCredentialType,
			CredentialID: e.CredentialID,
		})
	}
	return out
}

func transportNames(ts []protocol.AuthenticatorTransport) []string {
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		out = append(out, string(t))
	}
	return out
}
