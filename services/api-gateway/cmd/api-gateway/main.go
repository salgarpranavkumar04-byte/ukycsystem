package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"ukyc/services/api-gateway/internal/config"
	"ukyc/services/api-gateway/internal/db"
	"ukyc/services/api-gateway/internal/logging"
	"ukyc/services/api-gateway/internal/server"
)

func main() {
	// 1. Initialize Logger
	logger := logging.NewLogger()

	// 2. Load Configuration
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Configuration error: %v\n", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 3. Initialize Postgres
	var pgClient server.HealthPinger
	if p, err := db.NewPostgresClient(ctx, cfg.PostgresDSN); err != nil {
		logger.Error("failed to initialize postgres client", "error", err)
		// We log and continue so /healthz can report 503 instead of crashing on boot
	} else {
		defer p.Close()
		pgClient = p
		logger.Info("postgres client initialized")
	}

	// 4. Initialize Valkey
	var valkeyClient server.HealthPinger
	if v, err := db.NewValkeyClient(ctx, cfg.ValkeyAddr); err != nil {
		logger.Error("failed to initialize valkey client", "error", err)
		// We log and continue so /healthz can report 503 instead of crashing on boot
	} else {
		defer func() {
			if err := v.Close(); err != nil {
				logger.Error("failed to close valkey client", "error", err)
			}
		}()
		valkeyClient = v
		logger.Info("valkey client initialized")
	}

	// 5. Initialize Server
	srv := server.NewServer(cfg, logger, pgClient, valkeyClient)

	// 6. Start Server
	go func() {
		logger.Info("server started", "port", cfg.Port)
		if err := srv.Start(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server error", "error", err.Error())
			os.Exit(1)
		}
	}()

	// 7. Graceful Shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	logger.Info("shutting down server...")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("server forced to shutdown", "error", err.Error())
		os.Exit(1)
	}

	logger.Info("server exited cleanly")
}
