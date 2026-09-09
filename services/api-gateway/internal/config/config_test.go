package config

import (
	"os"
	"testing"
)

func TestLoad_HappyPath(t *testing.T) {
	os.Setenv("PORT", "8080")
	os.Setenv("POSTGRES_DSN", "postgres://user:pass@localhost:5432/db")
	os.Setenv("VALKEY_ADDR", "localhost:6379")
	os.Setenv("LOG_LEVEL", "info")
	os.Setenv("SECRETS_PATH", "/tmp/secrets")
	defer os.Clearenv()

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}

	if cfg.Port != "8080" {
		t.Errorf("Expected Port 8080, got %s", cfg.Port)
	}
}

func TestLoad_MissingVars(t *testing.T) {
	requiredVars := []string{
		"PORT",
		"POSTGRES_DSN",
		"VALKEY_ADDR",
		"LOG_LEVEL",
		"SECRETS_PATH",
	}

	for _, missingVar := range requiredVars {
		t.Run("Missing_"+missingVar, func(t *testing.T) {
			os.Clearenv()
			// Set all except missingVar
			for _, v := range requiredVars {
				if v != missingVar {
					os.Setenv(v, "dummy")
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
