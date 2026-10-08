// Package webhook tells an institution that something is waiting for it
// (P2.3).
//
// # What a webhook says, and what it must not
//
// It says: there is something of this kind to collect. Nothing more. No
// personal data, no reason code, not even which customer — the thing itself is
// fetched over the authenticated API, where the caller is already
// authorized and the answer is already scoped to them.
//
// That restraint is the design, not timidity. Phase 1's notices are
// deliberately coarse: a relier is told the class of thing that happened and
// never the issuer's own reason code (§8.4). A signed envelope that carried
// more would undo that, and it would do so over a URL an institution
// configured, logged by whatever sits in front of it.
//
// # Why signed, with a timestamp and a nonce
//
// The receiver has to be able to tell the platform's notification from anyone
// else's, and to refuse a copy of one it has already seen. The signature gives
// the first; the timestamp and the nonce give the second without the receiver
// having to remember every notification forever — it keeps nonces for as long
// as it accepts timestamps.
//
// # Why it cannot block anything
//
// Deliveries are written from the outbox, in the transaction that consumes the
// event. Sending happens afterwards, from a worker. A webhook that could not
// be delivered must never be a reason a state change rolls back: the
// institution can always pull.
package webhook

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/signing"
)

// Event types a webhook may announce. They are the *kinds* of thing an
// institution can collect, and they map one-to-one onto a pull route.
const (
	// EventNotice is anything in GET /api/v1/notices.
	EventNotice = "notice.available"
	// EventChangeNotification is anything in GET /api/v1/change-notifications.
	EventChangeNotification = "change-notification.available"
	// EventDeliveryAvailable is a transfer whose claims are ready to retrieve.
	EventDeliveryAvailable = "delivery.available"
	// EventDeliveryPush is an endpoint that wants the sealed package itself
	// rather than a notice that one is waiting (P2.2).
	//
	// A separate kind from delivery.available on purpose: that one carries a
	// notice with no personal data in it, this one carries claims sealed to the
	// institution's own key, and an institution should be able to say yes to
	// one without saying yes to the other.
	EventDeliveryPush = "delivery.push"
)

// EventTypes is every announceable kind.
func EventTypes() []string {
	return []string{EventNotice, EventChangeNotification, EventDeliveryAvailable}
}

// SubscribableEvents is what an endpoint may ask for. It is deliberately wider
// than EventTypes: a push is something an endpoint can be sent, but it is not a
// notification and the builder must never try to make one.
//
// The distinction is not pedantry. A notification is asserted to carry no
// personal data, and a test walks every announceable event to prove it. A push
// carries claims sealed to the institution's key. Keeping one list for both
// would mean a package could one day be built through the path that promises
// there is nothing sensitive in it.
func SubscribableEvents() []string {
	return append(EventTypes(), EventDeliveryPush)
}

// Subscribable reports whether an endpoint may ask for a kind.
func Subscribable(t string) bool {
	for _, known := range SubscribableEvents() {
		if known == t {
			return true
		}
	}
	return false
}

// KnownEvent reports whether a type is announceable — whether the builder may
// make a notification of it. An endpoint registering an unknown one is refused
// rather than silently never notified.
func KnownEvent(t string) bool {
	for _, known := range EventTypes() {
		if known == t {
			return true
		}
	}
	return false
}

// Notification is the body. Every field is either a kind, a time, or a value
// that identifies nothing about a person.
type Notification struct {
	// Ctx domain-separates the signature.
	Ctx string `json:"ctx"`
	// NotificationID is this notification, for the receiver's own idempotency.
	NotificationID string `json:"notification_id"`
	// EventType is the kind of thing to collect.
	EventType string `json:"event_type"`
	// InstitutionID is the recipient — their own id, which they know.
	InstitutionID string `json:"institution_id"`
	// CollectFrom is the route to fetch it from. A path, not a URL: the
	// institution already knows which platform it talks to.
	CollectFrom string `json:"collect_from"`
	// Count is how many are waiting, which is a number and not a record.
	Count int `json:"count"`
	// IssuedAt bounds how long this is acceptable, with Nonce against replay.
	IssuedAt string `json:"issued_at"`
	Nonce    string `json:"nonce"`
}

// collectFrom maps a kind to the route that serves it. A webhook that named no
// route would leave the receiver guessing.
func collectFrom(eventType string) (string, error) {
	switch eventType {
	case EventNotice:
		return "/api/v1/notices", nil
	case EventChangeNotification:
		return "/api/v1/change-notifications", nil
	case EventDeliveryAvailable:
		return "/api/v1/credential-transfers", nil
	}
	return "", fmt.Errorf("webhook: %q is not an announceable event", eventType)
}

// Signed is a notification ready to send, and to re-send unchanged.
type Signed struct {
	NotificationID uuid.UUID
	Body           []byte
	Signature      []byte
	Nonce          string
}

// Signer is the platform's own `webhook_signing` key (OD-24) — its own purpose
// rather than reusing the presentation-binding key, so a key compromise has one
// consequence rather than two.
type Signer = signing.Signer

// Builder makes signed notifications.
type Builder struct {
	signer Signer
	now    func() time.Time
}

// NewBuilder checks the signer is the right kind of key before anything is
// signed with it.
func NewBuilder(signer Signer) (*Builder, error) {
	if signer == nil {
		return nil, errors.New("webhook: a signer is required")
	}
	if signer.Purpose() != signing.PurposeWebhookSigning {
		return nil, fmt.Errorf("webhook: notifications are signed by a %s key, not %s",
			signing.PurposeWebhookSigning, signer.Purpose())
	}
	return &Builder{signer: signer, now: time.Now}, nil
}

// WithClock overrides the clock, for tests.
func (b *Builder) WithClock(now func() time.Time) *Builder {
	out := *b
	out.now = now
	return &out
}

// Build signs one notification.
func (b *Builder) Build(eventType string, institutionID uuid.UUID, count int) (Signed, error) {
	if !KnownEvent(eventType) {
		return Signed{}, fmt.Errorf("webhook: %q is not an announceable event", eventType)
	}
	if count <= 0 {
		// A notification that nothing is waiting is noise, and noise is what
		// makes a receiver stop reading.
		return Signed{}, errors.New("webhook: a notification announces at least one thing to collect")
	}
	route, err := collectFrom(eventType)
	if err != nil {
		return Signed{}, err
	}
	nonce, err := newNonce()
	if err != nil {
		return Signed{}, err
	}
	id := uuid.Must(uuid.NewV7())
	body := Notification{
		Ctx:            string(signing.CtxWebhookNotification),
		NotificationID: id.String(),
		EventType:      eventType,
		InstitutionID:  institutionID.String(),
		CollectFrom:    route,
		Count:          count,
		IssuedAt:       b.now().UTC().Format(time.RFC3339),
		Nonce:          nonce,
	}
	sig, err := signing.Sign(b.signer, signing.CtxWebhookNotification,
		signing.Header{Typ: "WebhookNotification"}, body)
	if err != nil {
		return Signed{}, fmt.Errorf("webhook: sign the notification: %w", err)
	}
	return Signed{NotificationID: id, Body: sig.SignedBytes, Signature: sig.Bytes, Nonce: nonce}, nil
}

// Headers are what a receiver checks, as a map so the sender need not know the
// signature's encoding.
func (s Signed) Headers() map[string]string {
	return map[string]string{
		"Content-Type":        "application/json",
		"X-UKYC-Signature":    base64.RawURLEncoding.EncodeToString(s.Signature),
		"X-UKYC-Nonce":        s.Nonce,
		"X-UKYC-Notification": s.NotificationID.String(),
	}
}

func newNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("webhook: read random: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// CarriesNoPersonalData is the rule this package exists to keep, as a function
// a test can call: a notification's fields are a kind, a time, a count, a
// nonce, the recipient's own id and a route. Anything else appearing in the
// body is a mistake, and this is what catches it.
func CarriesNoPersonalData(body []byte) error {
	// The body is the signing object: {ctx, hdr, payload}. The payload is what
	// a receiver reads, and what must carry nothing about a person.
	var object struct {
		Payload map[string]any `json:"payload"`
	}
	if err := json.Unmarshal(body, &object); err != nil {
		return fmt.Errorf("webhook: decode the notification: %w", err)
	}
	decoded := object.Payload
	allowed := map[string]bool{
		"ctx": true, "notification_id": true, "event_type": true, "institution_id": true,
		"collect_from": true, "count": true, "issued_at": true, "nonce": true,
	}
	var extra []string
	for k := range decoded {
		if !allowed[k] {
			extra = append(extra, k)
		}
	}
	if len(extra) > 0 {
		return fmt.Errorf("webhook: the notification carries %s, which a webhook must not: "+
			"a webhook says there is something to collect and nothing about what it is",
			strings.Join(extra, ", "))
	}
	return nil
}
