package httpapi

import (
	"context"
	"net/http"
	"regexp"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/auth"
)

type contextKey int

const (
	requestIDKey contextKey = iota
	routeKey
	principalKey
)

// RequestIDHeader is accepted from the caller and always echoed (§34.1).
const RequestIDHeader = "X-Request-Id"

// A client-supplied request id is echoed into logs and error bodies, so it is
// constrained rather than trusted: printable, bounded, and free of anything
// that could forge a log line.
var safeRequestID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// RequestIDFrom returns the request id carried in the context, or "".
func RequestIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey).(string)
	return id
}

// RouteFrom returns the route template, for example "POST /api/v1/sessions".
// Idempotency records are scoped by it, and it appears in logs.
func RouteFrom(ctx context.Context) string {
	route, _ := ctx.Value(routeKey).(string)
	return route
}

// PrincipalFrom returns the authenticated principal, and whether there was one.
func PrincipalFrom(ctx context.Context) (auth.Principal, bool) {
	p, ok := ctx.Value(principalKey).(auth.Principal)
	return p, ok
}

// WithPrincipal is exported for tests and for handlers that authenticate by
// another route; ordinary requests get theirs from Authenticate.
func WithPrincipal(ctx context.Context, p auth.Principal) context.Context {
	return context.WithValue(ctx, principalKey, p)
}

// WithRoute records the route template for the rest of the request.
func WithRoute(ctx context.Context, route string) context.Context {
	return context.WithValue(ctx, routeKey, route)
}

// RequestID assigns every request an id: the caller's when it is well-formed,
// a fresh one otherwise. The id is echoed in the response header and in every
// error body, so a caller reporting a problem can name the exact request.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(RequestIDHeader)
		if !safeRequestID.MatchString(id) {
			id = "req_" + uuid.NewString()
		}

		ctx := context.WithValue(r.Context(), requestIDKey, id)
		w.Header().Set(RequestIDHeader, id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Route records the route template each request matched, from the pattern the
// ServeMux resolved. Recorded as its own middleware so the value is available
// to idempotency and logging without either of them parsing the path.
func Route(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route := r.Pattern
		if route == "" {
			route = r.Method + " " + r.URL.Path
		}
		next.ServeHTTP(w, r.WithContext(WithRoute(r.Context(), route)))
	})
}
