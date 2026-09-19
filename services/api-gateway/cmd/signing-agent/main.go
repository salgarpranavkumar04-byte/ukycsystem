// Command signing-agent holds signing keys in its own process and signs only
// what their purpose, its institution or registry, and the artefact's schema
// allow (docs/phase-1/06-signatures-trust-registry-keys.md §20.3, ADR-018).
//
// Configuration, from the environment:
//
//	AGENT_MODE             trust | institution
//	AGENT_INSTITUTION_ID   institution mode: the institution it signs for
//	AGENT_KEYRING_NAME     institution mode: the name its keys are kept under
//	                       (default AGENT_INSTITUTION_ID). An institution
//	                       generates its admin key before the registry assigns
//	                       its id, so it names its keyring itself; key ids are
//	                       <name>.<purpose>.v<N>
//	TRUST_REGISTRY_ID      trust mode: the registry it signs for
//	AGENT_SECRETS_PATH     its own keyring (never the core's SECRETS_PATH)
//	AGENT_LISTEN           address (default 127.0.0.1:8443)
//	AGENT_TLS_CERT, AGENT_TLS_KEY, AGENT_CLIENT_CA   mTLS (trustctl pki dev)
//	AGENT_LOG_PATH         the hash-chained signing log
//	AGENT_RATE_PER_MINUTE, AGENT_RATE_PER_DAY        ceilings (defaults 600, 100000)
//	AGENT_RELOAD_INTERVAL  how often the keyring is re-read (default 30s); SIGHUP re-reads it at once
//	AGENT_ENVIRONMENT      institution mode: the environment it signs credentials for (default ENV)
//	ENV                    dev | test (the local keyring refuses prod)
//
// An institution agent holds every version of its keys the keyring still
// offers: during a rotation it signs with both the key being replaced and its
// successor. `trustctl agent disable-key` withdraws a version; the agent drops
// it at the next reload. A reload that fails leaves the agent holding no keys,
// refusing everything, rather than signing on with what it had.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(logger); err != nil {
		logger.Error("signing agent stopped", "error", err.Error())
		os.Exit(1)
	}
}

// noUnwrap: the agent's keyring holds signing keys only; nothing unwraps.
type noUnwrap struct{}

func (noUnwrap) RecordUnwrap(context.Context, keyprovider.UnwrapRecord) error {
	return errors.New("signing-agent: this keyring never unwraps")
}

func run(logger *slog.Logger) error {
	env := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	mode := agent.Mode(os.Getenv("AGENT_MODE"))
	secrets := os.Getenv("AGENT_SECRETS_PATH")
	if secrets == "" {
		return errors.New("AGENT_SECRETS_PATH is required: the agent's own keyring")
	}
	if core := os.Getenv("SECRETS_PATH"); core != "" && core == secrets {
		return errors.New("AGENT_SECRETS_PATH must not be the core's SECRETS_PATH")
	}
	perMinute, err1 := strconv.Atoi(env("AGENT_RATE_PER_MINUTE", "600"))
	perDay, err2 := strconv.Atoi(env("AGENT_RATE_PER_DAY", "100000"))
	if err := errors.Join(err1, err2); err != nil {
		return fmt.Errorf("rate limits: %w", err)
	}

	keyring, err := keyprovider.NewLocalKeyring(secrets, env("ENV", ""), noUnwrap{})
	if err != nil {
		return err
	}
	cfg := agent.Config{
		Mode: mode, InstitutionID: os.Getenv("AGENT_INSTITUTION_ID"), RegistryID: os.Getenv("TRUST_REGISTRY_ID"),
		Environment: env("AGENT_ENVIRONMENT", os.Getenv("ENV")),
		PerMinute:   perMinute, PerDay: perDay, Logger: logger,
	}
	reloadEvery, err := time.ParseDuration(env("AGENT_RELOAD_INTERVAL", "30s"))
	if err != nil || reloadEvery < time.Second {
		return errors.New("AGENT_RELOAD_INTERVAL is a duration of at least 1s")
	}
	keyringName := env("AGENT_KEYRING_NAME", cfg.InstitutionID)
	keys, err := loadKeys(keyring, mode, keyringName)
	if err != nil {
		return err
	}

	log, err := agent.OpenSigningLog(env("AGENT_LOG_PATH", secrets+"/signing-log.jsonl"))
	if err != nil {
		return err
	}
	a, err := agent.New(cfg, keys, log)
	if err != nil {
		return err
	}
	tlsConfig, err := agent.ServerTLS(os.Getenv("AGENT_TLS_CERT"), os.Getenv("AGENT_TLS_KEY"), os.Getenv("AGENT_CLIENT_CA"))
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr: env("AGENT_LISTEN", "127.0.0.1:8443"), Handler: a.Handler(), TLSConfig: tlsConfig,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
	}
	failed := make(chan error, 1)
	go func() {
		logger.Info("signing agent started", "mode", string(mode), "addr", srv.Addr, "keys", len(keys))
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			failed <- err
		}
	}()
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	tick := time.NewTicker(reloadEvery)
	defer tick.Stop()
	reload := func() {
		keys, err := loadKeys(keyring, mode, keyringName)
		if err == nil {
			err = a.Reload(keys)
		}
		if err != nil {
			logger.Error("signing keys could not be reloaded; refusing to sign until they can", "error", err.Error())
			_ = a.Reload(nil)
		}
	}
	for running := true; running; {
		select {
		case <-quit:
			running = false
		case err := <-failed:
			return err
		case <-hup:
			reload()
		case <-tick.C:
			reload()
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		return err
	}
	logger.Info("signing agent stopped cleanly")
	return nil
}

// loadKeys reads what the agent may sign with. A trust agent takes the latest
// version of each platform key; an institution agent every version not
// disabled.
func loadKeys(keyring *keyprovider.LocalKeyringProvider, mode agent.Mode, keyringName string) ([]agent.Key, error) {
	var keys []agent.Key
	switch mode {
	case agent.ModeTrust:
		for _, p := range []signing.Purpose{signing.PurposeRegistryOps, signing.PurposeTrustLog, signing.PurposePresentationBinding} {
			k, err := keyring.PlatformSigner(p)
			if errors.Is(err, keyprovider.ErrNoSuchSigningKey) {
				continue
			}
			if err != nil {
				return nil, err
			}
			keys = append(keys, k)
		}
	case agent.ModeInstitution:
		for _, p := range []signing.Purpose{signing.PurposeInstitutionAdmin, signing.PurposeCredentialSigning, signing.PurposeStatusSigning} {
			versions, err := keyring.InstitutionSigners(keyringName, p)
			if err != nil {
				return nil, err
			}
			for _, k := range versions {
				keys = append(keys, k)
			}
		}
	default:
		return nil, fmt.Errorf("AGENT_MODE is %q; want trust or institution", mode)
	}
	return keys, nil
}
