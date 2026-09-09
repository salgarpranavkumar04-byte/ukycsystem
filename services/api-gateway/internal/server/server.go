package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"ukyc/services/api-gateway/internal/config"
)

type Server struct {
	httpServer *http.Server
	logger     *slog.Logger
	cfg        *config.Config
}

// NewServer creates a new HTTP server.
func NewServer(cfg *config.Config, logger *slog.Logger) *Server {
	mux := http.NewServeMux()
	
	s := &Server{
		logger: logger,
		cfg:    cfg,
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
	// For Epic 0.2, we just return static 200 OK.
	// In Epic 0.3, this will be wired to real Postgres and Valkey checks.
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	
	response := map[string]string{
		"status":   "ok",
		"postgres": "ok",
		"valkey":   "ok",
	}
	
	json.NewEncoder(w).Encode(response)
}
