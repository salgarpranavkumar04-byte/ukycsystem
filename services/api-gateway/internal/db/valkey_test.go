package db

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestValkeyClient(t *testing.T) {
	addr := os.Getenv("VALKEY_ADDR")
	if addr == "" {
		t.Skip("Skipping Valkey integration test: VALKEY_ADDR is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := NewValkeyClient(ctx, addr)
	if err != nil {
		t.Fatalf("Failed to create valkey client: %v", err)
	}
	defer func() { _ = client.Close() }()

	if err := client.Ping(ctx); err != nil {
		t.Fatalf("Failed to ping valkey: %v", err)
	}
}
