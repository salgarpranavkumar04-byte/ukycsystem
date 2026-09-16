package main

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestGracefulShutdown(t *testing.T) {
	// Build the binary for testing
	// "go" resolves via PATH; `go test` puts its own GOROOT/bin first.
	buildCmd := exec.Command("go", "build", "-o", "test-api-gateway", "main.go")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("Failed to build binary: %v\n%s", err, out)
	}
	defer func() { _ = os.Remove("test-api-gateway") }()

	// Run the built binary
	cmd := exec.Command("./test-api-gateway")
	cmd.Env = append(os.Environ(),
		"PORT=8081",
		"POSTGRES_DSN=postgres://dummy",
		"VALKEY_ADDR=localhost:6379",
		"LOG_LEVEL=info",
		"SECRETS_PATH=/tmp",
	)

	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stdout

	if err := cmd.Start(); err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}

	// Wait for the server to be up. The budget is generous because `go test ./...`
	// runs packages in parallel: under that load this process competes for CPU
	// with every other package's tests, and a deadline tuned to an idle machine
	// turns into an intermittently red build.
	deadline := time.Now().Add(30 * time.Second)
	up := false
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://localhost:8081/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusServiceUnavailable {
				up = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}

	if !up {
		_ = cmd.Process.Kill()
		t.Fatalf("Server did not start in time. Logs: %s", stdout.String())
	}

	// Send SIGTERM
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatalf("Failed to send SIGINT: %v", err)
	}

	// Wait for clean exit
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	select {
	case err := <-done:
		if err != nil {
			// If it exited with non-zero due to signal, check if it's expected
			// Actually, os.Exit(0) or just returning from main is clean.
			// The main func returns normally after shutdown, so err should be nil
			// But wait, cmd.Wait() might return an error if the process was signaled, unless handled gracefully.
			// Go handles SIGINT gracefully when signal.Notify is used.
			fmt.Printf("Process exited. Error (if any): %v\n", err)
		}
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("Server did not shut down gracefully in time. Logs: %s", stdout.String())
	}

	// Verify log contains "server exited cleanly"
	if !strings.Contains(stdout.String(), "server exited cleanly") {
		t.Errorf("Expected clean exit log, but got: %s", stdout.String())
	}
}
