// Package gateway runs the API gateway process: configuration, connections,
// the HTTP server, the onboarding service's background work, and shutdown.
//
// Both entry points run it. cmd/api-gateway passes no extension and so can
// only ever serve real providers; cmd/api-gateway-dev, built with the dev tag,
// adds the stand-ins through Extend.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/agentclient"
	"ukyc/services/api-gateway/internal/config"
	"ukyc/services/api-gateway/internal/db"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/institutionclient"
	"ukyc/services/api-gateway/internal/logging"
	"ukyc/services/api-gateway/internal/ratelimit"
	"ukyc/services/api-gateway/internal/server"
	"ukyc/services/api-gateway/internal/service"
)

// Extend adds to the service settings before the service is built.
type Extend func(ctx context.Context, pool *pgxpool.Pool, settings *service.Settings) error

// Main runs the gateway until SIGINT or SIGTERM and returns the exit code.
func Main(extend Extend) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Configuration error: %v\n", err)
		return 1
	}
	level, err := logging.ParseLevel(cfg.LogLevel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Configuration error: %v\n", err)
		return 1
	}
	logger := logging.NewLoggerAt(os.Stdout, level)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var (
		pgClient server.HealthPinger
		pool     *pgxpool.Pool
	)
	if p, err := db.NewPostgresClient(ctx, cfg.PostgresDSN); err != nil {
		logger.Error("failed to initialize postgres client", "error", err)
		// Without the onboarding API, log and continue so /healthz can report
		// 503 instead of crashing on boot.
	} else {
		defer p.Close()
		pgClient = p
		pool = p.Pool
		logger.Info("postgres client initialized")
	}

	var (
		valkeyClient server.HealthPinger
		limiter      = ratelimit.NewValkey(nil) // fails closed until Valkey answers
	)
	if v, err := db.NewValkeyClient(ctx, cfg.ValkeyAddr); err != nil {
		logger.Error("failed to initialize valkey client", "error", err)
	} else {
		defer func() {
			if err := v.Close(); err != nil {
				logger.Error("failed to close valkey client", "error", err)
			}
		}()
		valkeyClient = v
		limiter = ratelimit.NewValkey(v.Client)
		logger.Info("valkey client initialized")
	}

	svc, err := build(ctx, cfg, pool, logger, extend, limiter)
	switch {
	case errors.Is(err, service.ErrNotConfigured):
		logger.Warn("onboarding API disabled: SECRETS_PATH is not set; serving the health check only")
	case err != nil:
		// A gateway configured for onboarding that cannot assemble it would
		// answer every request with an error; refusing to start says why once.
		logger.Error("onboarding service could not start", "error", err.Error())
		return 1
	}

	var opts []server.Options
	if svc != nil {
		o := server.Options{API: svc.API, Authenticator: svc.Authenticator, Idempotency: svc.Idempotency, Limiter: svc.Limiter}
		if svc.Transfers != nil {
			o.Holders = svc.Transfers
		}
		opts = append(opts, o)
	}
	srv := server.NewServer(cfg, logger, pgClient, valkeyClient, opts...)

	runCtx, stopRun := context.WithCancel(context.Background())
	defer stopRun()
	ran := make(chan struct{})
	if svc != nil {
		go func() {
			defer close(ran)
			svc.Run(runCtx)
		}()
	} else {
		close(ran)
	}

	failed := make(chan error, 1)
	go func() {
		logger.Info("server started", "port", cfg.Port)
		if err := srv.Start(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			failed <- err
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	code := 0
	select {
	case <-quit:
	case err := <-failed:
		logger.Error("server error", "error", err.Error())
		code = 1
	}
	logger.Info("shutting down server...")

	// Stop taking requests first, then stop the background work: a request in
	// flight may still enqueue work, and the outbox keeps it for next start.
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("server forced to shutdown", "error", err.Error())
		code = 1
	}
	stopRun()
	select {
	case <-ran:
	case <-time.After(15 * time.Second):
		// Anything cut short holds a lease that expires and is taken over.
		logger.Warn("background work did not stop in time")
	}

	logger.Info("server exited cleanly")
	return code
}

func build(ctx context.Context, cfg *config.Config, pool *pgxpool.Pool, logger *slog.Logger, extend Extend,
	limiter ratelimit.Limiter) (*service.Service, error) {
	if cfg.SecretsPath == "" {
		return nil, service.ErrNotConfigured
	}
	if pool == nil {
		return nil, errors.New("gateway: the onboarding service needs Postgres, which is unavailable")
	}
	settings := service.Settings{
		Env: cfg.Env, SecretsPath: cfg.SecretsPath, BlobPath: cfg.BlobPath, PolicyPath: cfg.PolicyPath,
		BaoAddress: cfg.BaoAddress, BaoToken: cfg.BaoToken, BaoMount: cfg.BaoMount, BaoPrefix: cfg.BaoPrefix,
		TrustAgent: service.TrustAgent{URL: cfg.TrustAgentURL, CAFile: cfg.AgentCAFile, CertFile: cfg.CoreTLSCert, KeyFile: cfg.CoreTLSKey},
		Logger:     logger, Limiter: limiter,
	}
	if cfg.TrustRegistryID != "" {
		roots, err := trust.ParseRoots(cfg.TrustRootPubkeys)
		if err != nil {
			return nil, fmt.Errorf("%w (TRUST_ROOT_PUBKEYS pins the roots of TRUST_REGISTRY_ID)", err)
		}
		settings.RegistryID, settings.Roots = cfg.TrustRegistryID, roots
	}
	agents, err := agentclient.ParseRoutes(cfg.InstitutionAgents)
	if err != nil {
		return nil, err
	}
	settings.InstitutionAgents = agents
	if cfg.InstitutionNodesPKI != "" {
		store, err := institutionclient.New(pool, cfg.InstitutionNodesPKI)
		if err != nil {
			return nil, err
		}
		settings.Institutions, settings.InstitutionNodes = store, true
	}
	if extend != nil {
		if err := extend(ctx, pool, &settings); err != nil {
			return nil, err
		}
	}
	return service.Build(ctx, pool, settings)
}
