// Command signing-agent holds signing keys in its own process and signs only
// what their purpose, its institution or registry, and the artefact's schema
// allow (docs/phase-1/06-signatures-trust-registry-keys.md §20.3, ADR-018).
//
// Configuration, from the environment:
//
//	AGENT_MODE             trust | institution
//	AGENT_INSTITUTION_ID   institution mode: the institution it signs for
//	TRUST_REGISTRY_ID      trust mode: the registry it signs for
//	AGENT_SECRETS_PATH     its own keyring (never the core's SECRETS_PATH)
//	AGENT_LISTEN           address (default 127.0.0.1:8443)
//	AGENT_TLS_CERT, AGENT_TLS_KEY, AGENT_CLIENT_CA   mTLS (trustctl pki dev)
//	AGENT_LOG_PATH         the hash-chained signing log
//	AGENT_RATE_PER_MINUTE, AGENT_RATE_PER_DAY        ceilings (defaults 600, 100000)
//	ENV                    dev | test (the local keyring refuses prod)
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
		PerMinute: perMinute, PerDay: perDay, Logger: logger,
	}
	var keys []agent.Key
	switch mode {
	case agent.ModeTrust:
		for _, p := range []signing.Purpose{signing.PurposeRegistryOps, signing.PurposeTrustLog, signing.PurposePresentationBinding} {
			k, err := keyring.PlatformSigner(p)
			if errors.Is(err, keyprovider.ErrNoSuchSigningKey) {
				continue
			}
			if err != nil {
				return err
			}
			keys = append(keys, k)
		}
	case agent.ModeInstitution:
		for _, p := range []signing.Purpose{signing.PurposeInstitutionAdmin, signing.PurposeCredentialSigning, signing.PurposeStatusSigning} {
			k, err := keyring.InstitutionSigner(cfg.InstitutionID, p)
			if errors.Is(err, keyprovider.ErrNoSuchSigningKey) {
				continue
			}
			if err != nil {
				return err
			}
			keys = append(keys, k)
		}
	default:
		return fmt.Errorf("AGENT_MODE is %q; want trust or institution", mode)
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
	select {
	case <-quit:
	case err := <-failed:
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		return err
	}
	logger.Info("signing agent stopped cleanly")
	return nil
}
