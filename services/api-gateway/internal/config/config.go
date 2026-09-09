package config

import (
	"fmt"
	"os"
)

type Config struct {
	Port         string
	PostgresDSN  string
	ValkeyAddr   string
	LogLevel     string
	SecretsPath  string
}

// Load reads configuration from environment variables.
func Load() (*Config, error) {
	requiredVars := []string{
		"PORT",
		"POSTGRES_DSN",
		"VALKEY_ADDR",
		"LOG_LEVEL",
		"SECRETS_PATH",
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
