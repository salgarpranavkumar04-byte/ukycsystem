package config

import (
	"fmt"
	"os"
)

type Config struct {
	Port        string
	PostgresDSN string
	ValkeyAddr  string
	LogLevel    string

	// SecretsPath is a placeholder for the Phase 2 OpenBao/secrets integration.
	// It is accepted by the config loader but no code path reads secrets from it.
	// See: Known Issues in docs/phase-0/known-issues.md
	SecretsPath string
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

	return &Config{
		Port:         os.Getenv("PORT"),
		PostgresDSN:  os.Getenv("POSTGRES_DSN"),
		ValkeyAddr:   os.Getenv("VALKEY_ADDR"),
		LogLevel:     os.Getenv("LOG_LEVEL"),
		SecretsPath:  os.Getenv("SECRETS_PATH"),
	}, nil
}
