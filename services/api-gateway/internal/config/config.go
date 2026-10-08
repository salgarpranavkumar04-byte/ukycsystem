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

	// TrustAgentURL is the trust-mode signing agent that holds the platform's
	// registry_ops key (docs/phase-1/06-signatures-trust-registry-keys.md
	// §20.3). With it set, the gateway loads no platform key of its own;
	// AgentCAFile, CoreTLSCert and CoreTLSKey are then required for mTLS.
	TrustAgentURL string
	AgentCAFile   string
	CoreTLSCert   string
	CoreTLSKey    string

	// TrustRegistryID and TrustRootPubkeys serve the trust registry: the
	// deployment's trust domain and its pinned roots (key-id=base64url,...).
	TrustRegistryID  string
	TrustRootPubkeys string

	// InstitutionAgents routes each institution to its own signing agent:
	// "<institution_id>=<agent name>@<https url>,…". An institution without one
	// cannot issue credentials.
	InstitutionAgents string
	// InstitutionNodesPKI, when set, puts institutions' data in their own
	// nodes (Phase 2B), reached over mTLS with the core certificate there.
	InstitutionNodesPKI string

	// BaoAddress, BaoToken, BaoMount and BaoPrefix move key-encryption keys
	// into OpenBao Transit (P2.1). Setting BAO_ADDR is what chooses it; with
	// ENV=prod it is required, because the alternative is a directory of key
	// files. BAO_TOKEN is read from the environment and never logged.
	BaoAddress string
	BaoToken   string
	BaoMount   string
	BaoPrefix  string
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

		TrustAgentURL: os.Getenv("TRUST_AGENT_URL"),
		AgentCAFile:   os.Getenv("AGENT_CA"),
		CoreTLSCert:   os.Getenv("CORE_TLS_CERT"),
		CoreTLSKey:    os.Getenv("CORE_TLS_KEY"),

		TrustRegistryID:  os.Getenv("TRUST_REGISTRY_ID"),
		TrustRootPubkeys: os.Getenv("TRUST_ROOT_PUBKEYS"),

		InstitutionAgents:   os.Getenv("INSTITUTION_AGENTS"),
		InstitutionNodesPKI: os.Getenv("INSTITUTION_NODES_PKI"),
		BaoAddress:          os.Getenv("BAO_ADDR"),
		BaoToken:            os.Getenv("BAO_TOKEN"),
		BaoMount:            os.Getenv("BAO_TRANSIT_MOUNT"),
		BaoPrefix:           os.Getenv("BAO_KEY_PREFIX"),
	}, nil
}
