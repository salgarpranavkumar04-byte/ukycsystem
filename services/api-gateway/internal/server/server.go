package server

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"ukyc/services/api-gateway/generated"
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
	s := &Server{
		logger: logger,
		cfg:    cfg,
		pg:     pg,
		valkey: valkey,
	}

	strictHandler := generated.NewStrictHandler(s, nil)
	handler := generated.Handler(strictHandler)

	s.httpServer = &http.Server{
		Addr:         ":" + cfg.Port,
		Handler:      handler,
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

func (s *Server) GetHealthz(ctx context.Context, request generated.GetHealthzRequestObject) (generated.GetHealthzResponseObject, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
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

	resp := generated.HealthResponse{
		Status:   "ok",
		Postgres: pgStatus,
		Valkey:   valkeyStatus,
	}

	if overallStatus != http.StatusOK {
		resp.Status = "error"
		return generated.GetHealthz503JSONResponse(resp), nil
	}

	return generated.GetHealthz200JSONResponse(resp), nil
}
