package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/authz"
	"ukyc/services/api-gateway/internal/httpapi"
	"ukyc/services/api-gateway/internal/idempotency"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func pool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		dsn = os.Getenv("POSTGRES_DSN")
	}
	if dsn == "" || dsn == "postgres://dummy" {
		t.Skip("Skipping middleware test: set APP_DSN to the ukyc_app connection string")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	p, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := p.Ping(ctx); err != nil {
		p.Close()
		t.Skipf("Skipping middleware test: PostgreSQL is not reachable: %v", err)
	}
	t.Cleanup(p.Close)
	return p
}

// harness is a route protected by the full chain, over a real database.
type harness struct {
	pool   *pgxpool.Pool
	server *httptest.Server
	apiKey string
	// calls counts how often the protected handler actually ran.
	calls *atomic.Int32
}

const testRoute = "POST /api/v1/test-resources"

func newHarness(t *testing.T, roles []string, action authz.Action, handler http.HandlerFunc) *harness {
	t.Helper()

	p := pool(t)
	ctx := context.Background()

	tenantID := uuid.Must(uuid.NewV7())
	if _, err := p.Exec(ctx,
		`INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE',$2)`,
		tenantID, "http test "+tenantID.String()[:8]); err != nil {
		t.Fatalf("insert tenant: %v", err)
	}

	instID := uuid.Must(uuid.NewV7())
	if _, err := p.Exec(ctx, `
		INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
		VALUES ($1,$2,$3,'Test Bank','ACTIVE','dev')`,
		instID, tenantID, "LEI-"+instID.String()); err != nil {
		t.Fatalf("insert institution: %v", err)
	}

	key, err := auth.GenerateKey("dev")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := p.Exec(ctx, `
		INSERT INTO api_principals (principal_id, tenant_id, label, key_prefix, key_hash, roles, status)
		VALUES ($1,$2,'http test',$3,$4,$5,'ACTIVE')`,
		uuid.Must(uuid.NewV7()), tenantID, key.Prefix, key.Hash, roles); err != nil {
		t.Fatalf("insert principal: %v", err)
	}

	authStore, err := auth.NewStore(p)
	if err != nil {
		t.Fatalf("auth.NewStore: %v", err)
	}
	idemStore, err := idempotency.New(p, time.Hour)
	if err != nil {
		t.Fatalf("idempotency.New: %v", err)
	}

	calls := &atomic.Int32{}
	counted := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		handler(w, r)
	})

	protected := httpapi.Chain(counted,
		httpapi.Authenticate(authStore, quiet()),
		httpapi.Authorize(action, quiet()),
		httpapi.Idempotent(idemStore, quiet()),
	)

	mux := http.NewServeMux()
	mux.Handle("/", httpapi.NotFound(quiet()))
	mux.Handle(testRoute, protected)

	srv := httptest.NewServer(httpapi.Chain(mux, httpapi.RequestID, httpapi.Route))
	t.Cleanup(srv.Close)

	return &harness{pool: p, server: srv, apiKey: key.Plaintext, calls: calls}
}

func okHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(`{"created":true}`))
}

type requestOpts struct {
	key    string
	idem   string
	body   string
	method string
}

func (h *harness) do(t *testing.T, o requestOpts) *http.Response {
	t.Helper()

	method := o.method
	if method == "" {
		method = http.MethodPost
	}
	req, err := http.NewRequest(method, h.server.URL+"/api/v1/test-resources", strings.NewReader(o.body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if o.key != "" {
		req.Header.Set("Authorization", "Bearer "+o.key)
	}
	if o.idem != "" {
		req.Header.Set(httpapi.IdempotencyKeyHeader, o.idem)
	}

	resp, err := h.server.Client().Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func decodeError(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("the response is not a JSON error body: %v", err)
	}
	return body
}

// -------------------------------------------------------------- authentication

func TestARequestWithoutAValidKeyIsRejectedIdentically(t *testing.T) {
	h := newHarness(t, []string{"onboarding"}, authz.ActionSessionCreate, okHandler)

	unknown, err := auth.GenerateKey("dev")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// Every one of these presented *some* credential. They must be
	// indistinguishable from each other, or the endpoint becomes an oracle for
	// which prefixes exist and which keys are revoked.
	//
	// "No credential at all" is deliberately excluded: it says nothing about
	// which keys exist, because the client already knows it sent none, and a
	// distinct message there is what tells a developer what they forgot.
	presented := map[string]string{
		"garbage":       "not-a-key",
		"wrong vendor":  "other_dev_aaaa_bbbb",
		"unknown key":   unknown.Plaintext,
		"wrong secret":  h.apiKey[:len(h.apiKey)-4] + "AAAA",
		"wrong env":     strings.Replace(h.apiKey, "_dev_", "_prod_", 1),
		"prefix only":   "ukyc_dev_" + strings.Split(h.apiKey, "_")[2],
		"bearer prefix": "Bearer " + h.apiKey,
	}

	bodies := map[string]string{}
	for name, key := range presented {
		t.Run(name, func(t *testing.T) {
			resp := h.do(t, requestOpts{key: key, idem: "idem-" + uuid.NewString()})
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status %d, want 401", resp.StatusCode)
			}
			body := decodeError(t, resp)
			if body["code"] != string(httpapi.CodeUnauthenticated) {
				t.Fatalf("code is %v, want UNAUTHENTICATED", body["code"])
			}
			bodies[name] = fmt.Sprint(body["code"], "|", body["message"])
		})
	}

	var first, firstName string
	for name, body := range bodies {
		if first == "" {
			first, firstName = body, name
			continue
		}
		if body != first {
			t.Fatalf("%q and %q are distinguishable:\n  %s\n  %s", firstName, name, first, body)
		}
	}

	t.Run("no credential", func(t *testing.T) {
		resp := h.do(t, requestOpts{idem: "idem-" + uuid.NewString()})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status %d, want 401", resp.StatusCode)
		}
		if body := decodeError(t, resp); body["code"] != string(httpapi.CodeUnauthenticated) {
			t.Fatalf("code is %v, want UNAUTHENTICATED", body["code"])
		}
	})

	if h.calls.Load() != 0 {
		t.Fatalf("the handler ran %d times behind a failed authentication", h.calls.Load())
	}
}

func TestAValidKeyReachesTheHandler(t *testing.T) {
	h := newHarness(t, []string{"onboarding"}, authz.ActionSessionCreate, okHandler)

	resp := h.do(t, requestOpts{key: h.apiKey, idem: "idem-" + uuid.NewString(), body: `{"a":1}`})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status %d, want 201: %v", resp.StatusCode, decodeError(t, resp))
	}
	if h.calls.Load() != 1 {
		t.Fatalf("the handler ran %d times, want 1", h.calls.Load())
	}
}

func TestThePrincipalReachesTheHandler(t *testing.T) {
	var seen auth.Principal
	h := newHarness(t, []string{"onboarding", "reviewer"}, authz.ActionSessionCreate,
		func(w http.ResponseWriter, r *http.Request) {
			p, ok := httpapi.PrincipalFrom(r.Context())
			if !ok {
				t.Error("the handler received no principal")
			}
			seen = p
			okHandler(w, r)
		})

	h.do(t, requestOpts{key: h.apiKey, idem: "idem-" + uuid.NewString()})

	if seen.TenantID == uuid.Nil {
		t.Fatal("the principal carries no tenant")
	}
	if !seen.HasRole(auth.RoleOnboarding) || !seen.HasRole(auth.RoleReviewer) {
		t.Fatalf("the principal carries roles %v", seen.Roles)
	}
}

// -------------------------------------------------------------- authorization

func TestAPrincipalWithoutTheRoleIsForbidden(t *testing.T) {
	h := newHarness(t, []string{"relier"}, authz.ActionReviewResolve, okHandler)

	resp := h.do(t, requestOpts{key: h.apiKey, idem: "idem-" + uuid.NewString()})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}

	body := decodeError(t, resp)
	if body["code"] != string(httpapi.CodeForbidden) {
		t.Fatalf("code is %v, want FORBIDDEN", body["code"])
	}
	details, _ := body["details"].(map[string]any)
	if details["reason_code"] != string(authz.ReasonRoleMissing) {
		t.Fatalf("details are %v; the reason code did not survive", details)
	}
	if h.calls.Load() != 0 {
		t.Fatal("the handler ran behind a denied authorization")
	}
}

func TestAnUnknownActionIsForbiddenEvenForAFullyPrivilegedKey(t *testing.T) {
	// Deny by default, proven through the HTTP layer rather than only in the
	// rule table: a handler wired to an action with no rule is unreachable.
	h := newHarness(t, []string{"onboarding", "reviewer", "issuer_admin", "relier", "audit_reader", "governance"},
		authz.Action("credential.issue"), okHandler)

	resp := h.do(t, requestOpts{key: h.apiKey, idem: "idem-" + uuid.NewString()})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}
	if h.calls.Load() != 0 {
		t.Fatal("an action with no rule reached its handler")
	}
}

// -------------------------------------------------------------- idempotency

func TestAMutatingRequestRequiresAnIdempotencyKey(t *testing.T) {
	h := newHarness(t, []string{"onboarding"}, authz.ActionSessionCreate, okHandler)

	resp := h.do(t, requestOpts{key: h.apiKey})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", resp.StatusCode)
	}
	if body := decodeError(t, resp); body["code"] != string(httpapi.CodeIdempotencyKeyRequired) {
		t.Fatalf("code is %v, want IDEMPOTENCY_KEY_REQUIRED", body["code"])
	}
	if h.calls.Load() != 0 {
		t.Fatal("a request with no idempotency key reached the handler")
	}
}

func TestAMalformedIdempotencyKeyIsRejected(t *testing.T) {
	h := newHarness(t, []string{"onboarding"}, authz.ActionSessionCreate, okHandler)

	// A newline is not among these: Go's client and server both refuse a header
	// value containing one, so the middleware's own check for it can never be
	// reached over HTTP. It stays in the pattern as defence in depth.
	for name, key := range map[string]string{
		"too short": "abc",
		"spaces":    "abc def ghi",
		"too long":  strings.Repeat("a", 256),
		"semicolon": "abcdefgh;drop",
		"percent":   "abcdefgh%00",
		"unicode":   "abcdefgh\u00e9",
		"slash":     "abcdefgh/../x",
	} {
		t.Run(name, func(t *testing.T) {
			resp := h.do(t, requestOpts{key: h.apiKey, idem: key})
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status %d, want 400", resp.StatusCode)
			}
		})
	}
	if h.calls.Load() != 0 {
		t.Fatal("a malformed idempotency key reached the handler")
	}
}

func TestARetriedRequestReplaysWithoutRunningTheHandlerAgain(t *testing.T) {
	h := newHarness(t, []string{"onboarding"}, authz.ActionSessionCreate, okHandler)
	idem := "idem-" + uuid.NewString()

	first := h.do(t, requestOpts{key: h.apiKey, idem: idem, body: `{"a":1}`})
	firstBody, _ := io.ReadAll(first.Body)

	second := h.do(t, requestOpts{key: h.apiKey, idem: idem, body: `{"a":1}`})
	secondBody, _ := io.ReadAll(second.Body)

	if second.StatusCode != first.StatusCode {
		t.Fatalf("replay status %d, original %d", second.StatusCode, first.StatusCode)
	}
	if string(secondBody) != string(firstBody) {
		t.Fatalf("replay body %q, original %q", secondBody, firstBody)
	}
	if second.Header.Get("Idempotent-Replay") != "true" {
		t.Fatal("the replay was not marked as one")
	}
	if h.calls.Load() != 1 {
		t.Fatalf("the handler ran %d times across a request and its retry, want 1", h.calls.Load())
	}
}

func TestTheSameKeyWithADifferentBodyIsRefusedAtTheHTTPLayer(t *testing.T) {
	h := newHarness(t, []string{"onboarding"}, authz.ActionSessionCreate, okHandler)
	idem := "idem-" + uuid.NewString()

	h.do(t, requestOpts{key: h.apiKey, idem: idem, body: `{"amount":100}`})

	resp := h.do(t, requestOpts{key: h.apiKey, idem: idem, body: `{"amount":9999}`})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("status %d, want 422", resp.StatusCode)
	}
	if body := decodeError(t, resp); body["code"] != string(httpapi.CodeIdempotencyKeyReused) {
		t.Fatalf("code is %v, want IDEMPOTENCY_KEY_REUSED", body["code"])
	}
	if h.calls.Load() != 1 {
		t.Fatalf("the handler ran %d times; the second request should not have reached it", h.calls.Load())
	}
}

func TestTheHandlerStillReadsTheBodyBehindTheIdempotencyMiddleware(t *testing.T) {
	// The middleware reads the body to digest it. If it did not hand it back,
	// every handler behind it would see an empty request.
	var seen string
	h := newHarness(t, []string{"onboarding"}, authz.ActionSessionCreate,
		func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			seen = string(b)
			okHandler(w, r)
		})

	h.do(t, requestOpts{key: h.apiKey, idem: "idem-" + uuid.NewString(), body: `{"claim":"x"}`})

	if seen != `{"claim":"x"}` {
		t.Fatalf("the handler saw body %q, want the original", seen)
	}
}

func TestConcurrentRetriesRunTheHandlerOnce(t *testing.T) {
	// Deterministic rather than timed: the duplicates are sent only once the
	// first request is provably inside its handler, and the handler is released
	// only after they have all been answered. An earlier version slept 200 ms and
	// hoped; under the full race-detector suite the duplicates arrived after the
	// first request had finished, and the test failed on scheduling alone.
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once

	h := newHarness(t, []string{"onboarding"}, authz.ActionSessionCreate,
		func(w http.ResponseWriter, r *http.Request) {
			once.Do(func() { close(started) })
			<-release
			okHandler(w, r)
		})

	idem := "idem-" + uuid.NewString()

	firstStatus := make(chan int, 1)
	go func() {
		resp := h.do(t, requestOpts{key: h.apiKey, idem: idem, body: `{}`})
		firstStatus <- resp.StatusCode
	}()

	<-started

	// While the first request holds the key, every duplicate is told to retry.
	for i := range 5 {
		resp := h.do(t, requestOpts{key: h.apiKey, idem: idem, body: `{}`})
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("duplicate %d during the original got %d, want 409", i+1, resp.StatusCode)
		}
		body := decodeError(t, resp)
		if body["code"] != string(httpapi.CodeConflict) || body["retryable"] != true {
			t.Fatalf("duplicate %d got %v; it must be a retryable CONFLICT", i+1, body)
		}
	}

	close(release)
	if got := <-firstStatus; got != http.StatusCreated {
		t.Fatalf("the original request got %d, want 201", got)
	}

	// After it completes, a retry replays the stored answer.
	replay := h.do(t, requestOpts{key: h.apiKey, idem: idem, body: `{}`})
	if replay.StatusCode != http.StatusCreated || replay.Header.Get("Idempotent-Replay") != "true" {
		t.Fatalf("a retry after completion got %d (replay=%q), want the stored 201",
			replay.StatusCode, replay.Header.Get("Idempotent-Replay"))
	}

	if h.calls.Load() != 1 {
		t.Fatalf("the handler ran %d times for one idempotency key, want 1", h.calls.Load())
	}
}

func TestAPanickingHandlerReleasesItsClaimSoTheClientCanRetry(t *testing.T) {
	var shouldPanic atomic.Bool
	shouldPanic.Store(true)

	h := newHarness(t, []string{"onboarding"}, authz.ActionSessionCreate,
		func(w http.ResponseWriter, r *http.Request) {
			if shouldPanic.Load() {
				panic("boom")
			}
			okHandler(w, r)
		})
	// net/http logs the panic and closes the connection; keep both out of the
	// test's output and out of its failure conditions.
	h.server.Config.ErrorLog = stdlog.New(io.Discard, "", 0)

	idem := "idem-" + uuid.NewString()

	req, err := http.NewRequest(http.MethodPost, h.server.URL+"/api/v1/test-resources", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.apiKey)
	req.Header.Set(httpapi.IdempotencyKeyHeader, idem)
	if resp, err := h.server.Client().Do(req); err == nil {
		_ = resp.Body.Close()
	}

	shouldPanic.Store(false)

	resp := h.do(t, requestOpts{key: h.apiKey, idem: idem, body: "{}"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status %d after retrying a panicked request, want 201: %v",
			resp.StatusCode, decodeError(t, resp))
	}
}

// -------------------------------------------------------------- error shape

func TestAnUnroutedRequestGetsTheSharedErrorShape(t *testing.T) {
	h := newHarness(t, []string{"onboarding"}, authz.ActionSessionCreate, okHandler)

	resp, err := h.server.Client().Get(h.server.URL + "/no/such/path")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d, want 404", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content type is %q; an unrouted request did not get the shared shape", ct)
	}

	body := decodeError(t, resp)
	for _, field := range []string{"code", "message", "retryable", "request_id"} {
		if _, present := body[field]; !present {
			t.Errorf("the error body has no %q", field)
		}
	}
	if body["request_id"] == "" {
		t.Error("an unrouted request got no request id to quote")
	}
}

func TestEveryFailureCarriesARequestIDTheCallerCanQuote(t *testing.T) {
	h := newHarness(t, []string{"relier"}, authz.ActionReviewResolve, okHandler)

	resp := h.do(t, requestOpts{key: h.apiKey, idem: "idem-" + uuid.NewString()})
	header := resp.Header.Get(httpapi.RequestIDHeader)
	if header == "" {
		t.Fatal("no request id header on a failed request")
	}
	if body := decodeError(t, resp); body["request_id"] != header {
		t.Fatalf("body request id %v does not match the header %q", body["request_id"], header)
	}
}
