package api_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"ukyc/services/api-gateway/internal/api"
	"ukyc/services/api-gateway/internal/httpapi"
)

// A route nobody classified is refused, and its handler never runs.
func TestAnUnclassifiedRouteIsRefusedNotServed(t *testing.T) {
	served := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served = true })
	h := api.Protect(api.ProtectOptions{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})(next)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/unclassified", nil)
	req = req.WithContext(httpapi.WithRoute(req.Context(), "GET /api/v1/unclassified"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if served || rec.Code != http.StatusInternalServerError {
		t.Fatalf("an unclassified route answered %d, handler served=%v", rec.Code, served)
	}

	// A classified, protected route with no authenticator configured is
	// unavailable, not open.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/audit/records", nil)
	req = req.WithContext(httpapi.WithRoute(req.Context(), "GET /api/v1/audit/records"))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if served || rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a protected route without an authenticator answered %d, handler served=%v", rec.Code, served)
	}
}
