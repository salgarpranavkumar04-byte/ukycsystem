package httpapi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/authz"
	"ukyc/services/api-gateway/internal/idempotency"
	"ukyc/services/api-gateway/internal/tracing"
)

// IdempotencyKeyHeader is required on every mutating tenant endpoint (§34.1).
const IdempotencyKeyHeader = "Idempotency-Key"

// Authenticator verifies a presented credential.
type Authenticator interface {
	Authenticate(ctx context.Context, presented string) (auth.Principal, error)
}

// Authenticate rejects any request without a valid tenant API key.
//
// Every failure is reported as UNAUTHENTICATED with the same message. Which
// part was wrong — the format, the prefix, the secret, the status — is a fact
// about the credential, and distinguishing them turns the endpoint into an
// oracle for probing which keys exist.
func Authenticate(a Authenticator, logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			presented, ok := bearerToken(r)
			if !ok {
				Write(w, r, logger, Errorf(CodeUnauthenticated, "a tenant API key is required"))
				return
			}

			principal, err := a.Authenticate(r.Context(), presented)
			if err != nil {
				Write(w, r, logger, Errorf(CodeUnauthenticated, "the API key is not valid").WithCause(err))
				return
			}

			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), principal)))
		})
	}
}

// Authorize denies a request whose principal may not attempt the action.
//
// Ownership is not checked here: it is enforced by tenant-scoped queries, so a
// resource of another tenant reads as absent. That is deliberate — a 403 on
// someone else's id would confirm the id exists (§24.2).
func Authorize(action authz.Action, logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			principal, ok := PrincipalFrom(r.Context())
			if !ok {
				// Authorize behind no Authenticate is a wiring bug. Failing
				// closed here means it cannot become an open endpoint.
				Write(w, r, logger, Errorf(CodeUnauthenticated, "a tenant API key is required"))
				return
			}

			if decision := authz.Decide(principal, action); !decision.Allowed {
				Write(w, r, logger, Errorf(CodeForbidden, "this principal may not perform %s", action).
					WithDetails(map[string]string{"reason_code": string(decision.Reason)}).
					WithCause(errors.New(decision.Error())))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// A key is echoed nowhere, but it is stored and compared, so its shape is
// constrained rather than trusted.
var safeIdempotencyKey = regexp.MustCompile(`^[A-Za-z0-9._:-]{8,255}$`)

// ValidIdempotencyKey reports whether a key has the accepted shape.
func ValidIdempotencyKey(k string) bool { return safeIdempotencyKey.MatchString(k) }

// MaxIdempotentBody bounds the request body an idempotency record can digest.
// Beyond it the request is refused rather than read into memory.
const MaxIdempotentBody = 1 << 20 // 1 MiB

// Idempotent makes a mutating endpoint safely retryable.
//
// The body is read once so it can be digested, then handed back to the handler.
// A replay of a completed key returns the stored response without running the
// handler at all; a concurrent duplicate is told to retry; the same key with a
// different body is refused.
func Idempotent(store *idempotency.Store, logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			principal, ok := PrincipalFrom(r.Context())
			if !ok {
				Write(w, r, logger, Errorf(CodeUnauthenticated, "a tenant API key is required"))
				return
			}

			keyValue := r.Header.Get(IdempotencyKeyHeader)
			if keyValue == "" {
				Write(w, r, logger, Errorf(CodeIdempotencyKeyRequired,
					"%s is required on mutating requests", IdempotencyKeyHeader))
				return
			}
			if !safeIdempotencyKey.MatchString(keyValue) {
				Write(w, r, logger, Errorf(CodeValidationFailed,
					"%s must be 8 to 255 characters of letters, digits, dot, dash, colon or underscore",
					IdempotencyKeyHeader))
				return
			}

			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxIdempotentBody))
			if err != nil {
				Write(w, r, logger, Errorf(CodePayloadTooLarge,
					"the request body is larger than %d bytes", MaxIdempotentBody).WithCause(err))
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))

			route := RouteFrom(r.Context())
			key := idempotency.Key{
				TenantID:    principal.TenantID,
				PrincipalID: principal.ID,
				Route:       route,
				Value:       keyValue,
			}
			hash := idempotency.RequestHash(r.Method, route, body)

			replay, err := store.Begin(r.Context(), key, hash)
			switch {
			case errors.Is(err, idempotency.ErrKeyReused):
				Write(w, r, logger, Errorf(CodeIdempotencyKeyReused,
					"this %s was already used with a different request", IdempotencyKeyHeader).WithCause(err))
				return
			case errors.Is(err, idempotency.ErrInProgress):
				Write(w, r, logger, Errorf(CodeConflict,
					"an identical request is in progress; retry shortly").WithCause(err))
				return
			case err != nil:
				Write(w, r, logger, Errorf(CodeInternal, "the request could not be completed").WithCause(err))
				return
			}

			if replay != nil {
				writeReplay(w, replay)
				return
			}

			// From here the key is claimed. Every exit must either complete it
			// or release it, or the client cannot retry until it expires.
			rec := &recorder{ResponseWriter: w, status: http.StatusOK}
			completed := false
			defer func() {
				if completed {
					return
				}
				// The handler panicked or never wrote. Release the claim so the
				// client can retry, then let the panic continue unwinding.
				if abandonErr := store.Abandon(r.Context(), key); abandonErr != nil && logger != nil {
					logger.ErrorContext(r.Context(), "could not release an idempotency claim",
						"request_id", RequestIDFrom(r.Context()), "error", abandonErr)
				}
			}()

			next.ServeHTTP(rec, r)
			completed = true

			if err := store.Complete(r.Context(), key, idempotency.Response{
				Status: rec.status,
				Body:   rec.body.Bytes(),
			}); err != nil && logger != nil {
				// The response has already gone out; the record is what is lost,
				// so a retry re-executes. Worth an error line, not a 500.
				logger.ErrorContext(r.Context(), "could not record an idempotent response",
					"request_id", RequestIDFrom(r.Context()), "error", err)
			}
		})
	}
}

func writeReplay(w http.ResponseWriter, replay *idempotency.Response) {
	w.Header().Set("Content-Type", "application/json")
	// Tells a caller its retry was answered from the record rather than
	// executed again — the difference matters when debugging a client.
	w.Header().Set("Idempotent-Replay", "true")
	w.WriteHeader(replay.Status)
	_, _ = w.Write(replay.Body)
}

// recorder captures a handler's response so it can be stored and replayed.
type recorder struct {
	http.ResponseWriter
	status  int
	body    bytes.Buffer
	written bool
}

func (rec *recorder) WriteHeader(status int) {
	if rec.written {
		return
	}
	rec.status = status
	rec.written = true
	rec.ResponseWriter.WriteHeader(status)
}

func (rec *recorder) Write(b []byte) (int, error) {
	if !rec.written {
		rec.WriteHeader(http.StatusOK)
	}
	rec.body.Write(b)
	return rec.ResponseWriter.Write(b)
}

func bearerToken(r *http.Request) (string, bool) {
	header := r.Header.Get("Authorization")
	if header == "" {
		return "", false
	}
	scheme, token, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", false
	}
	return token, true
}

// Chain applies middleware in the order given: the first is outermost.
func Chain(h http.Handler, middleware ...func(http.Handler) http.Handler) http.Handler {
	for i := len(middleware) - 1; i >= 0; i-- {
		h = middleware[i](h)
	}
	return h
}

// Traced starts a span for a request and records what came back.
//
// It continues the caller's trace when one arrived, so a request that crosses
// the gateway into an agent and on to the registry keeps one trace id and can
// be followed across all three.
//
// The span is named and attributed from the *registered pattern*, never the
// request's own path: the path carries identifiers chosen by whoever sent it,
// and a trace backend is not a place to find out what they chose.
func Traced(pattern string, next http.Handler, w http.ResponseWriter, r *http.Request) {
	ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
	ctx, span := tracing.Start(ctx, pattern, tracing.Route(pattern))
	defer span.End()
	rec := &recorder{ResponseWriter: w, status: http.StatusOK}
	next.ServeHTTP(rec, r.WithContext(ctx))
	span.SetAttributes(tracing.Status(rec.status))
}
