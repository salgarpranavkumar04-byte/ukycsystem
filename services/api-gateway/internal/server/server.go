package server

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/api"
	"ukyc/services/api-gateway/internal/config"
	"ukyc/services/api-gateway/internal/httpapi"
	"ukyc/services/api-gateway/internal/idempotency"
	"ukyc/services/api-gateway/internal/ratelimit"
)

type HealthPinger interface {
	Ping(ctx context.Context) error
}

type Server struct {
	// Handlers serve the Phase 1A API; the health check is the server's own.
	*api.Handlers

	httpServer *http.Server
	logger     *slog.Logger
	cfg        *config.Config
	pg         HealthPinger
	valkey     HealthPinger
	opts       Options
}

// Options are the API's dependencies. Left empty, the server answers its
// health check and refuses every API route with DEPENDENCY_UNAVAILABLE.
type Options struct {
	API           *api.Handlers
	Authenticator httpapi.Authenticator
	Idempotency   *idempotency.Store
	// Holders authenticates holder sessions and Limiter counts code
	// redemptions; without them the holder channel is refused.
	Holders api.HolderAuthenticator
	Limiter ratelimit.Limiter
}

// Server timeouts. WriteTimeout runs from the end of the request headers to the
// end of the response, so every deadline a handler sets on an upstream call
// must end well inside it, or the handler's error response is never delivered.
const (
	ReadTimeout  = 10 * time.Second
	WriteTimeout = 10 * time.Second
)

// NewServer creates a new HTTP server.
func NewServer(cfg *config.Config, logger *slog.Logger, pg HealthPinger, valkey HealthPinger, opts ...Options) *Server {
	s := &Server{
		logger: logger,
		cfg:    cfg,
		pg:     pg,
		valkey: valkey,
	}
	if len(opts) > 0 {
		s.opts = opts[0]
	}
	s.Handlers = s.opts.API
	if s.Handlers == nil {
		s.Handlers = api.New(api.Deps{})
	}

	s.httpServer = &http.Server{
		Addr:         ":" + cfg.Port,
		Handler:      s.router(),
		ReadTimeout:  ReadTimeout,
		WriteTimeout: WriteTimeout,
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
	// The holder's page, on the platform's own origin, in dev only. It is
	// registered whatever the environment, so its route is always classified;
	// the handler is what refuses to serve it elsewhere.
	if s.cfg != nil {
		mux.Handle(api.HolderPageRoute, api.HolderPage(s.cfg.Env, s.logger))
	}

	strictHandler := generated.NewStrictHandlerWithOptions(s, nil, generated.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			httpapi.Write(w, r, s.logger,
				httpapi.Errorf(httpapi.CodeValidationFailed, "the request could not be read").WithCause(err))
		},
		// Handler errors arrive here too. Kernel errors keep their meaning —
		// NOT_FOUND, CONFLICT, PRECONDITION_FAILED with its reason code — and
		// anything unrecognised is INTERNAL.
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			httpapi.Write(w, r, s.logger, httpapi.FromKernel(err))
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

	// Protection runs before the generated wrapper parses parameters, so an
	// unauthenticated caller learns nothing from validation errors. The matched
	// pattern is resolved from the mux first; api.Protect needs it.
	protect := api.Protect(api.ProtectOptions{Authenticator: s.opts.Authenticator, Idempotency: s.opts.Idempotency,
		Holders: s.opts.Holders, Limiter: s.opts.Limiter, Logger: s.logger})
	protected := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := mux.Handler(r)
		r = r.WithContext(httpapi.WithRoute(r.Context(), pattern))
		protect(handler).ServeHTTP(w, r)
	})

	// RequestID is outermost so even an unrouted request gets an id to quote.
	return httpapi.Chain(protected, httpapi.RequestID)
}

// Handler returns the full handler chain, for tests that serve it themselves.
func (s *Server) Handler() http.Handler { return s.httpServer.Handler }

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
