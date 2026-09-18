package config

import (
	"os"
	"testing"
)

func TestLoad_HappyPath(t *testing.T) {
	t.Setenv("PORT", "8080")
	t.Setenv("POSTGRES_DSN", "postgres://user@localhost:5432/db")
	t.Setenv("VALKEY_ADDR", "localhost:6379")
	t.Setenv("LOG_LEVEL", "info")
	t.Setenv("SECRETS_PATH", "/tmp/secrets")
	defer os.Clearenv()

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}

	if cfg.Port != "8080" {
		t.Errorf("Expected Port 8080, got %s", cfg.Port)
	}

	if cfg.SecretsPath != "/tmp/secrets" {
		t.Errorf("Expected SecretsPath /tmp/secrets, got %s", cfg.SecretsPath)
	}
}

func TestLoad_SecretsPathOptional(t *testing.T) {
	os.Clearenv()
	t.Setenv("PORT", "8080")
	t.Setenv("POSTGRES_DSN", "postgres://user@localhost:5432/db")
	t.Setenv("VALKEY_ADDR", "localhost:6379")
	t.Setenv("LOG_LEVEL", "info")
	// SECRETS_PATH intentionally not set
	defer os.Clearenv()

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Expected no error when SECRETS_PATH is missing, got %v", err)
	}

	if cfg.SecretsPath != "" {
		t.Errorf("Expected empty SecretsPath, got %s", cfg.SecretsPath)
	}
}

func TestLoad_MissingVars(t *testing.T) {
	requiredVars := []string{
		"PORT",
		"POSTGRES_DSN",
		"VALKEY_ADDR",
		"LOG_LEVEL",
	}

	for _, missingVar := range requiredVars {
		t.Run("Missing_"+missingVar, func(t *testing.T) {
			os.Clearenv()
			// Set all except missingVar
			for _, v := range requiredVars {
				if v != missingVar {
					t.Setenv(v, "dummy")
				}
			}

			_, err := Load()
			if err == nil {
				t.Fatalf("Expected error for missing %s, got nil", missingVar)
			}

			expectedErr := "missing required environment variable: " + missingVar
			if err.Error() != expectedErr {
				t.Errorf("Expected error %q, got %q", expectedErr, err.Error())
			}
		})
	}
}

func TestLoad_RejectsAnUnknownLogLevel(t *testing.T) {
	t.Setenv("PORT", "8080")
	t.Setenv("POSTGRES_DSN", "postgres://user@localhost:5432/db")
	t.Setenv("VALKEY_ADDR", "localhost:6379")
	t.Setenv("LOG_LEVEL", "verbose")
	if _, err := Load(); err == nil {
		t.Fatal("LOG_LEVEL=verbose was accepted; it would have been silently ignored")
	}
}
