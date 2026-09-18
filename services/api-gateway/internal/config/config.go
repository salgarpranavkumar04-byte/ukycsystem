package config

import (
	"fmt"
	"os"

	"ukyc/services/api-gateway/internal/logging"
)

type Config struct {
	Port        string
	PostgresDSN string
	ValkeyAddr  string
	LogLevel    string

	// SecretsPath is the local keyring root (docs/phase-1/07-encryption.md §22.6):
	// key-encryption keys, digest keys and the platform signing key. Setting it
	// enables the onboarding API and its background work; Phase 2 replaces the
	// local keyring with OpenBao.
	SecretsPath string
	// Env is the deployment environment: dev, test or prod. Required with
	// SECRETS_PATH; there is no default, because a wrong environment changes
	// which providers and keys are trusted.
	Env string
	// BlobPath holds encrypted raw documents. Required with SECRETS_PATH.
	BlobPath string
	// PolicyPath is a directory of institution policy files. Required with
	// SECRETS_PATH.
	PolicyPath string
}

// Load reads configuration from environment variables.
func Load() (*Config, error) {
	requiredVars := []string{
		"PORT",
		"POSTGRES_DSN",
		"VALKEY_ADDR",
		"LOG_LEVEL",
	}

	for _, v := range requiredVars {
		if os.Getenv(v) == "" {
			return nil, fmt.Errorf("missing required environment variable: %s", v)
		}
	}

	// Checked here, so a mistyped level stops the start rather than being
	// quietly replaced by a default.
	if _, err := logging.ParseLevel(os.Getenv("LOG_LEVEL")); err != nil {
		return nil, err
	}

	return &Config{
		Port:        os.Getenv("PORT"),
		PostgresDSN: os.Getenv("POSTGRES_DSN"),
		ValkeyAddr:  os.Getenv("VALKEY_ADDR"),
		LogLevel:    os.Getenv("LOG_LEVEL"),
		SecretsPath: os.Getenv("SECRETS_PATH"),
		Env:         os.Getenv("ENV"),
		BlobPath:    os.Getenv("BLOB_PATH"),
		PolicyPath:  os.Getenv("POLICY_PATH"),
	}, nil
}
