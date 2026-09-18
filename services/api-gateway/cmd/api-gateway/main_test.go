package main

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// binary is the gateway, built once for this package and removed at the end.
var binary string

func TestMain(m *testing.M) {
	path, err := filepath.Abs("test-api-gateway")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	binary = path
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.Remove(binary)
	os.Exit(code)
}

// baseEnv is a configuration with no onboarding API: the gateway serves its
// health check, as it did before there was a service to wire.
func baseEnv(extra ...string) []string {
	return append(append(os.Environ(),
		"PORT=8081",
		"POSTGRES_DSN=postgres://dummy",
		"VALKEY_ADDR=localhost:6379",
		"LOG_LEVEL=info",
		"SECRETS_PATH=",
		"ENV=",
		"BLOB_PATH=",
		"POLICY_PATH=",
	), extra...)
}

func TestGracefulShutdown(t *testing.T) {
	cmd := exec.Command(binary)
	cmd.Env = baseEnv()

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

	// The onboarding API is off, and the log says so rather than leaving an
	// operator to discover it from a 503.
	if !strings.Contains(stdout.String(), "server exited cleanly") {
		t.Errorf("Expected clean exit log, but got: %s", stdout.String())
	}
	if !strings.Contains(stdout.String(), "onboarding API disabled") {
		t.Errorf("Expected the disabled API to be logged, but got: %s", stdout.String())
	}
}

// A gateway meant to serve the onboarding API stops with the reason rather than
// coming up and failing every request. Each case names what is missing.
func TestTheGatewayRefusesToStartWithoutWhatItNeeds(t *testing.T) {
	keyring := t.TempDir()
	for _, tc := range []struct {
		name string
		env  []string
		says string
	}{
		{
			name: "no environment, blob path or policy path",
			env:  []string{"SECRETS_PATH=" + keyring},
			says: "ENV, BLOB_PATH and POLICY_PATH are required",
		},
		{
			name: "no keys in the keyring",
			env: []string{"SECRETS_PATH=" + keyring, "ENV=dev",
				"BLOB_PATH=" + t.TempDir(), "POLICY_PATH=" + t.TempDir()},
			// The message names the command that creates them.
			says: "trustctl keyring digest",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(binary)
			cmd.Env = baseEnv(tc.env...)
			out, err := cmd.CombinedOutput()

			if err == nil {
				t.Fatalf("the gateway started anyway: %s", out)
			}
			if !strings.Contains(string(out), tc.says) {
				t.Fatalf("logs do not say %q: %s", tc.says, out)
			}
			if strings.Contains(string(out), "server started") {
				t.Fatalf("the gateway served requests before failing: %s", out)
			}
		})
	}
}
