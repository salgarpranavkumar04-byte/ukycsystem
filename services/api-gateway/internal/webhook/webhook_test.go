package webhook_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/webhook"
)

func signer(t *testing.T, purpose signing.Purpose) *signing.LocalSigner {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	s, err := signing.NewLocalSigner("webhook-key-1", purpose, private)
	if err != nil {
		t.Fatalf("NewLocalSigner: %v", err)
	}
	return s
}

func builder(t *testing.T) *webhook.Builder {
	t.Helper()
	b, err := webhook.NewBuilder(signer(t, signing.PurposeWebhookSigning))
	if err != nil {
		t.Fatalf("NewBuilder: %v", err)
	}
	return b
}

// The rule this package exists to keep: a webhook says there is something to
// collect, and nothing about what it is.
//
// Not "we were careful" — a function the test calls, so the day somebody adds
// a customer reference "to save a round trip", this fails.
func TestANotificationCarriesNoPersonalData(t *testing.T) {
	b := builder(t)
	institution := uuid.Must(uuid.NewV7())
	for _, event := range webhook.EventTypes() {
		signed, err := b.Build(event, institution, 3)
		if err != nil {
			t.Fatalf("Build(%s): %v", event, err)
		}
		if err := webhook.CarriesNoPersonalData(signed.Body); err != nil {
			t.Fatalf("%s: %v", event, err)
		}
		// And the recipient's own id is the only identifier in it.
		var object struct {
			Payload map[string]any `json:"payload"`
		}
		if err := json.Unmarshal(signed.Body, &object); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if object.Payload["institution_id"] != institution.String() {
			t.Fatalf("the notification names %v", object.Payload["institution_id"])
		}
		// It names a route to collect from, so the receiver is not guessing.
		if route, _ := object.Payload["collect_from"].(string); !strings.HasPrefix(route, "/api/v1/") {
			t.Fatalf("%s names no route to collect from: %q", event, route)
		}
	}
}

// The guard itself must bite, or it is decoration. A body with anything else in
// it is refused.
func TestTheNoPersonalDataGuardCatchesAnExtraField(t *testing.T) {
	leaky, err := json.Marshal(map[string]any{
		"payload": map[string]any{
			"ctx": "ukyc/webhook-notification/v1", "notification_id": uuid.Nil.String(),
			"event_type": webhook.EventNotice, "institution_id": uuid.Nil.String(),
			"collect_from": "/api/v1/notices", "count": 1,
			"issued_at": time.Now().UTC().Format(time.RFC3339), "nonce": "abc",
			// The field somebody adds to save a round trip.
			"customer_reference": "fx-pass-001",
		},
	})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	err = webhook.CarriesNoPersonalData(leaky)
	if err == nil {
		t.Fatal("a notification carrying a customer reference was accepted")
	}
	if !strings.Contains(err.Error(), "customer_reference") {
		t.Fatalf("the error does not name the offending field: %v", err)
	}
}

// A signature is over the notification, under its own context, so a webhook
// signature can never be read as anything else.
func TestANotificationIsSignedUnderItsOwnContext(t *testing.T) {
	b := builder(t)
	signed, err := b.Build(webhook.EventNotice, uuid.Must(uuid.NewV7()), 1)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	var object struct {
		Ctx string `json:"ctx"`
	}
	if err := json.Unmarshal(signed.Body, &object); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if object.Ctx != string(signing.CtxWebhookNotification) {
		t.Fatalf("signed under %q", object.Ctx)
	}
	if len(signed.Signature) == 0 || signed.Nonce == "" {
		t.Fatalf("the notification is not signed or carries no nonce: %+v", signed)
	}
}

// Only a webhook-signing key signs webhooks. Reusing the platform's
// presentation-binding key would give one compromise two consequences.
func TestOnlyAWebhookKeySignsWebhooks(t *testing.T) {
	for _, wrong := range []signing.Purpose{
		signing.PurposePresentationBinding, signing.PurposeTrustLog,
		signing.PurposeRegistryOps, signing.PurposeCredentialSigning,
	} {
		if _, err := webhook.NewBuilder(signer(t, wrong)); err == nil {
			t.Fatalf("a %s key was accepted as a webhook signer", wrong)
		}
	}
}

// Each notification carries its own nonce, so a receiver can refuse a copy of
// one it has already seen without remembering them forever.
func TestEveryNotificationHasItsOwnNonce(t *testing.T) {
	b := builder(t)
	seen := map[string]bool{}
	for range 50 {
		signed, err := b.Build(webhook.EventNotice, uuid.Must(uuid.NewV7()), 1)
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if seen[signed.Nonce] {
			t.Fatalf("nonce %s was issued twice", signed.Nonce)
		}
		seen[signed.Nonce] = true
	}
}

// A notification that nothing is waiting is noise, and noise is what makes a
// receiver stop reading.
func TestANotificationAnnouncesSomething(t *testing.T) {
	b := builder(t)
	for _, count := range []int{0, -1} {
		if _, err := b.Build(webhook.EventNotice, uuid.Must(uuid.NewV7()), count); err == nil {
			t.Fatalf("a notification of %d things was built", count)
		}
	}
}

// An unknown event is refused when it is built, rather than sent to an
// endpoint that will never understand it.
func TestAnUnknownEventIsRefused(t *testing.T) {
	b := builder(t)
	if _, err := b.Build("credential.minted", uuid.Must(uuid.NewV7()), 1); err == nil {
		t.Fatal("an unknown event type was built")
	}
	if webhook.KnownEvent("credential.minted") {
		t.Fatal("an unknown event reported as known")
	}
}

// The headers are what a receiver checks.
func TestTheHeadersCarryTheSignatureAndNonce(t *testing.T) {
	b := builder(t)
	signed, err := b.Build(webhook.EventChangeNotification, uuid.Must(uuid.NewV7()), 2)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	h := signed.Headers()
	for _, key := range []string{"X-UKYC-Signature", "X-UKYC-Nonce", "X-UKYC-Notification"} {
		if h[key] == "" {
			t.Fatalf("header %s is missing: %v", key, h)
		}
	}
	if h["X-UKYC-Nonce"] != signed.Nonce {
		t.Fatal("the nonce header does not match the body's")
	}
}

// A push is something an endpoint may ask for, and is not a notification. The
// builder must refuse to make one: a notification is asserted to carry no
// personal data, and a pushed package carries claims. One list for both is how
// a package would one day be built through the path that promises there is
// nothing sensitive in it.
func TestAPushIsSubscribableButNotAnnounceable(t *testing.T) {
	if !webhook.Subscribable(webhook.EventDeliveryPush) {
		t.Fatal("an endpoint cannot ask to be sent packages")
	}
	if webhook.KnownEvent(webhook.EventDeliveryPush) {
		t.Fatal("a package counts as an announceable notification")
	}
	for _, e := range webhook.EventTypes() {
		if !webhook.Subscribable(e) {
			t.Errorf("%s is announceable but an endpoint may not ask for it", e)
		}
	}
	b := builder(t)
	if _, err := b.Build(webhook.EventDeliveryPush, uuid.New(), 1); err == nil {
		t.Fatal("the builder made a notification out of a package kind")
	}
}
