package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"ukyc/services/api-gateway/internal/config"
)

type HealthPinger interface {
	Ping(ctx context.Context) error
}

type Server struct {
	httpServer *http.Server
	logger     *slog.Logger
	cfg        *config.Config
	pg         HealthPinger
	valkey     HealthPinger
}

// NewServer creates a new HTTP server.
func NewServer(cfg *config.Config, logger *slog.Logger, pg HealthPinger, valkey HealthPinger) *Server {
	mux := http.NewServeMux()

	s := &Server{
		logger: logger,
		cfg:    cfg,
		pg:     pg,
		valkey: valkey,
	}

	mux.HandleFunc("/healthz", s.handleHealthz)

	s.httpServer = &http.Server{
		Addr:         ":" + cfg.Port,
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	return s
}

// Start starts the HTTP server.
func (s *Server) Start() error {
	return s.httpServer.ListenAndServe()
}

// Shutdown gracefully shuts down the server.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	pgStatus := "ok"
	valkeyStatus := "ok"
	overallStatus := http.StatusOK

	if s.pg != nil {
		if err := s.pg.Ping(ctx); err != nil {
			pgStatus = "down"
			overallStatus = http.StatusServiceUnavailable
			s.logger.Error("postgres healthcheck failed", "error", err)
		}
	} else {
		pgStatus = "unconfigured"
	}

	if s.valkey != nil {
		if err := s.valkey.Ping(ctx); err != nil {
			valkeyStatus = "down"
			overallStatus = http.StatusServiceUnavailable
			s.logger.Error("valkey healthcheck failed", "error", err)
		}
	} else {
		valkeyStatus = "unconfigured"
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(overallStatus)

	response := map[string]string{
		"status":   "ok",
		"postgres": pgStatus,
		"valkey":   valkeyStatus,
	}

	if overallStatus != http.StatusOK {
		response["status"] = "error"
	}

	json.NewEncoder(w).Encode(response)
}
