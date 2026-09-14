package db

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestPostgresClient(t *testing.T) {
	dsn := os.Getenv("POSTGRES_DSN")
	if dsn == "" || dsn == "postgres://dummy" {
		t.Skip("Skipping Postgres integration test: POSTGRES_DSN not set to a real database")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := NewPostgresClient(ctx, dsn)
	if err != nil {
		t.Fatalf("Failed to create postgres client: %v", err)
	}
	defer client.Close()

	if err := client.Ping(ctx); err != nil {
		t.Fatalf("Failed to ping postgres: %v", err)
	}
}
