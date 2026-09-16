package server

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/config"
	"ukyc/services/api-gateway/internal/httpapi"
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

	s.httpServer = &http.Server{
		Addr:         ":" + cfg.Port,
		Handler:      s.router(),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	return s
}

// router builds the handler chain.
//
// Every response that is not a handler's own 2xx passes through httpapi.Write:
// the generated decoder's rejections, the strict server's encoder failures, and
// requests that matched no route at all. A client therefore parses one error
// shape, never net/http's plain text (story P1.1/S13).
func (s *Server) router() http.Handler {
	mux := http.NewServeMux()
	// Catch-all, registered first so the generated routes override it.
	mux.Handle("/", httpapi.NotFound(s.logger))

	strictHandler := generated.NewStrictHandlerWithOptions(s, nil, generated.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			httpapi.Write(w, r, s.logger,
				httpapi.Errorf(httpapi.CodeValidationFailed, "the request could not be read").WithCause(err))
		},
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			httpapi.Write(w, r, s.logger,
				httpapi.Errorf(httpapi.CodeInternal, "the response could not be written").WithCause(err))
		},
	})

	handler := generated.HandlerWithOptions(strictHandler, generated.StdHTTPServerOptions{
		BaseRouter: mux,
		ErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			httpapi.Write(w, r, s.logger,
				httpapi.Errorf(httpapi.CodeValidationFailed, "the request could not be read").WithCause(err))
		},
		// Route runs inside the mux, where the matched pattern is known.
		Middlewares: []generated.MiddlewareFunc{httpapi.Route},
	})

	// RequestID is outermost so even an unrouted request gets an id to quote.
	return httpapi.Chain(handler, httpapi.RequestID)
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
