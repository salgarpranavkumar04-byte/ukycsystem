package service

import (
	"context"
	"errors"
	"testing"

	"ukyc/services/api-gateway/internal/kernel/outbox"
)

// Two consumers of one topic both run. The notice router and the KYC change
// both read an issuer's credential events, and a deployment where the second
// replaced the first would route no notices at all — silently, because each
// consumer's own tests pass.
func TestTwoConsumersOfOneTopicBothRun(t *testing.T) {
	var ran []string
	record := func(name string) outbox.Handler {
		return func(context.Context, outbox.Message) error {
			ran = append(ran, name)
			return nil
		}
	}
	handlers := map[string]outbox.Handler{"credential": record("router")}
	subscribe(handlers, map[string]outbox.Handler{"credential": record("change"), "kyc_change": record("propagation")})

	if len(handlers) != 2 {
		t.Fatalf("topics %v", handlers)
	}
	if err := handlers["credential"](context.Background(), outbox.Message{}); err != nil {
		t.Fatalf("credential: %v", err)
	}
	if len(ran) != 2 || ran[0] != "router" || ran[1] != "change" {
		t.Fatalf("ran %v, want the router then the change", ran)
	}
}

// A handler that fails stops the ones after it, so the message is retried from
// the beginning rather than half-applied. Every handler is idempotent, which is
// what makes that safe.
func TestAFailedHandlerStopsTheRest(t *testing.T) {
	boom := errors.New("the first consumer failed")
	var second bool
	chained := both(
		func(context.Context, outbox.Message) error { return boom },
		func(context.Context, outbox.Message) error { second = true; return nil },
	)
	if err := chained(context.Background(), outbox.Message{}); !errors.Is(err, boom) {
		t.Fatalf("the error was %v", err)
	}
	if second {
		t.Error("the second consumer ran after the first failed")
	}
}
