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
//	ENV                    dev | test | prod (the local keyring refuses prod)
//	AGENT_BAO_ADDR, AGENT_BAO_TOKEN
//	                       when set, the keys live in OpenBao transit and never
//	                       leave it: the agent asks OpenBao to sign (P2.1).
//	                       Required with ENV=prod. The token must not be the
//	                       core's BAO_TOKEN: a core that could call transit/sign
//	                       itself would skip every check this agent makes.
//	                       AGENT_BAO_MOUNT and AGENT_BAO_PREFIX locate the keys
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
	"strings"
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

	if t := os.Getenv("AGENT_BAO_TOKEN"); t != "" && t == os.Getenv("BAO_TOKEN") {
		return errors.New("AGENT_BAO_TOKEN must not be the core's BAO_TOKEN: the core would be able to sign without the agent")
	}
	keyring, err := keySourceFor(env("ENV", ""), secrets, os.Getenv("AGENT_BAO_ADDR"), os.Getenv("AGENT_BAO_TOKEN"),
		os.Getenv("AGENT_BAO_MOUNT"), os.Getenv("AGENT_BAO_PREFIX"))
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

// keySource is where an agent's keys are: files under its own secrets path in
// development, or OpenBao transit, where the private half never leaves.
type keySource interface {
	// platformKey is the latest version of a platform key; nil when absent.
	platformKey(purpose signing.Purpose) (agent.Key, error)
	// institutionKeys is every version of an institution key still usable.
	institutionKeys(name string, purpose signing.Purpose) ([]agent.Key, error)
}

// keySourceFor chooses where the keys live. A production agent with no OpenBao
// is refused here as well as by the keyring, because an agent that silently
// fell back to files would be the custody this epic exists to remove.
func keySourceFor(environment, secrets, baoAddr, baoToken, baoMount, baoPrefix string) (keySource, error) {
	if strings.TrimSpace(baoAddr) == "" {
		if strings.EqualFold(strings.TrimSpace(environment), "prod") {
			return nil, errors.New("ENV=prod requires AGENT_BAO_ADDR: an agent's keys belong in OpenBao, not in files")
		}
		keyring, err := keyprovider.NewLocalKeyring(secrets, environment, noUnwrap{})
		if err != nil {
			return nil, err
		}
		return localSource{keyring}, nil
	}
	bao, err := keyprovider.NewTransit(keyprovider.TransitConfig{
		Address: baoAddr, Token: baoToken, Mount: baoMount, Prefix: baoPrefix, Env: environment, Audit: noUnwrap{},
	})
	if err != nil {
		return nil, err
	}
	return transitSource{bao}, nil
}

type localSource struct {
	k *keyprovider.LocalKeyringProvider
}

func (s localSource) platformKey(purpose signing.Purpose) (agent.Key, error) {
	k, err := s.k.PlatformSigner(purpose)
	if errors.Is(err, keyprovider.ErrNoSuchSigningKey) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return k, nil
}

func (s localSource) institutionKeys(name string, purpose signing.Purpose) ([]agent.Key, error) {
	versions, err := s.k.InstitutionSigners(name, purpose)
	if err != nil {
		return nil, err
	}
	out := make([]agent.Key, 0, len(versions))
	for _, k := range versions {
		out = append(out, k)
	}
	return out, nil
}

type transitSource struct{ p *keyprovider.TransitProvider }

func (s transitSource) platformKey(purpose signing.Purpose) (agent.Key, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	versions, err := s.p.TransitSigners(ctx, keyprovider.PlatformOwner, purpose)
	if err != nil || len(versions) == 0 {
		return nil, err
	}
	return versions[len(versions)-1], nil
}

func (s transitSource) institutionKeys(name string, purpose signing.Purpose) ([]agent.Key, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	versions, err := s.p.TransitSigners(ctx, name, purpose)
	if err != nil {
		return nil, err
	}
	out := make([]agent.Key, 0, len(versions))
	for _, k := range versions {
		out = append(out, k)
	}
	return out, nil
}

// loadKeys reads what the agent may sign with. A trust agent takes the latest
// version of each platform key; an institution agent every version not
// disabled.
func loadKeys(keyring keySource, mode agent.Mode, keyringName string) ([]agent.Key, error) {
	var keys []agent.Key
	switch mode {
	case agent.ModeTrust:
		for _, p := range []signing.Purpose{signing.PurposeRegistryOps, signing.PurposeTrustLog, signing.PurposePresentationBinding} {
			k, err := keyring.platformKey(p)
			if err != nil {
				return nil, err
			}
			if k != nil {
				keys = append(keys, k)
			}
		}
	case agent.ModeInstitution:
		for _, p := range []signing.Purpose{signing.PurposeInstitutionAdmin, signing.PurposeCredentialSigning, signing.PurposeStatusSigning} {
			versions, err := keyring.institutionKeys(keyringName, p)
			if err != nil {
				return nil, err
			}
			keys = append(keys, versions...)
		}
	default:
		return nil, fmt.Errorf("AGENT_MODE is %q; want trust or institution", mode)
	}
	return keys, nil
}
