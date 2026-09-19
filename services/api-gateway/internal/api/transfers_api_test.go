package api_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/api"
	"ukyc/services/api-gateway/internal/auth"
)

func rpNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// holderClient calls the holder channel with the session cookie, and never a
// tenant key.
type holderClient struct {
	t      *testing.T
	srv    *httptest.Server
	cookie string
}

func (h holderClient) do(method, path string, body any, idempotencyKey string) response {
	h.t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			h.t.Fatalf("encode: %v", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, h.srv.URL+path, reader)
	if err != nil {
		h.t.Fatalf("request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	if h.cookie != "" {
		req.AddCookie(&http.Cookie{Name: api.HolderCookie, Value: h.cookie})
	}
	res, err := h.srv.Client().Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(res.Body)
	out := response{status: res.StatusCode, header: res.Header, raw: raw}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func (h holderClient) get(path string) response { return h.do(http.MethodGet, path, nil, "") }
func (h holderClient) post(path string, body any) response {
	return h.do(http.MethodPost, path, body, "holder-"+uuid.NewString())
}

// open redeems a request code, returning the holder's client with its cookie.
func open(t *testing.T, srv *httptest.Server, code string) (holderClient, response) {
	t.Helper()
	anon := holderClient{t: t, srv: srv}
	res := anon.post("/api/v1/holder/sessions", map[string]any{"request_code": code})
	if res.status != http.StatusCreated {
		return anon, res
	}
	for _, c := range (&http.Response{Header: res.header}).Cookies() {
		if c.Name == api.HolderCookie {
			return holderClient{t: t, srv: srv, cookie: c.Value}, res
		}
	}
	t.Fatalf("no holder cookie in %v", res.header)
	return anon, res
}

func codeOf(r response, field string) (qr, human string) {
	m, _ := r.body[field].(map[string]any)
	qr, _ = m["qr"].(string)
	human, _ = m["human"].(string)
	return qr, human
}

// §34.2 C, D and E over HTTP, as far as selection: Bank A hands its customer a
// share code; Bank B asks for claims and gets a request code; the holder opens
// a session with it (a cookie, and the channel's headers) and selects Bank A's
// credential. Bank B sees IN_PROGRESS throughout and nothing of Bank A; another
// bank sees nothing at all. The holder cancels, and the session closes.
func TestATransferReachesSelectionOverTheAPI(t *testing.T) {
	w := newWorld(t)
	bank := w.stack.IssuingTenant(t, false)
	w.agents.Add(t, bank.InstitutionID, "dev", bank.CredentialKey, bank.StatusKey)
	admin := client{t, w.srv, w.stack.Key(t, bank.Tenant, auth.RoleIssuerAdmin)}
	cred, _ := w.stack.IssuedBound(t, bank, "api-presenter-"+uuid.NewString()[:8])
	relier := w.stack.RelyingTenant(t)
	rp := client{t, w.srv, w.stack.Key(t, relier, auth.RoleRelier)}

	shared := admin.post("/api/v1/credentials/"+cred.String()+"/share-codes", nil).must(t, http.StatusCreated)
	shareQR, _ := codeOf(shared, "share_code")
	created := rp.post("/api/v1/credential-transfer-sessions", map[string]any{
		"purpose_code": "ACCOUNT_OPENING", "requested_claims": []string{"legal_name", "date_of_birth"}, "min_assurance": "AL1",
		"rp_nonce": rpNonce(),
	}).must(t, http.StatusCreated)
	transfer := created.str("presentation_id")
	_, requestHuman := codeOf(created, "request_code")
	if requestHuman == "" {
		t.Fatalf("created %s", created.raw)
	}
	projection := func() response {
		return rp.get("/api/v1/credential-transfer-sessions/"+transfer).must(t, http.StatusOK)
	}
	if v := projection(); v.str("status") != "IN_PROGRESS" {
		t.Fatalf("the relier's view: %s", v.raw)
	}

	holder, opened := open(t, w.srv, requestHuman)
	opened.must(t, http.StatusCreated)
	cookie := opened.header.Get("Set-Cookie")
	for _, attr := range []string{"HttpOnly", "Secure", "SameSite=Strict", "Path=/api/v1/holder"} {
		if !strings.Contains(cookie, attr) {
			t.Errorf("the holder cookie lacks %s: %s", attr, cookie)
		}
	}
	for header, want := range map[string]string{
		"Content-Security-Policy": "frame-ancestors 'none'", "X-Content-Type-Options": "nosniff",
		"Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
	} {
		if !strings.Contains(opened.header.Get(header), want) {
			t.Errorf("%s is %q", header, opened.header.Get(header))
		}
	}
	current := holder.get("/api/v1/holder/sessions/current").must(t, http.StatusOK)
	if current.str("state") != "HOLDER_ENGAGED" || current.str("scope") != "ENGAGED" || current.str("recipient_name") != "Relying Bank" {
		t.Fatalf("the holder's view: %s", current.raw)
	}
	selected := holder.post("/api/v1/holder/sessions/current/credential-selection", map[string]any{"share_code": shareQR}).must(t, http.StatusOK)
	if selected.str("state") != "CREDENTIAL_SELECTED" || selected.str("scope") != "SELECTED" {
		t.Fatalf("after selection: %s", selected.raw)
	}
	if v := projection(); v.str("status") != "IN_PROGRESS" || strings.Contains(string(v.raw), bank.InstitutionID.String()) {
		t.Fatalf("the relier learned something at selection: %s", v.raw)
	}

	// Another relier: not found. The issuer, lacking the relier role: refused.
	stranger := client{t, w.srv, w.stack.Key(t, w.stack.RelyingTenant(t), auth.RoleRelier)}
	stranger.get("/api/v1/credential-transfer-sessions/"+transfer).must(t, http.StatusNotFound)
	admin.get("/api/v1/credential-transfer-sessions/"+transfer).must(t, http.StatusForbidden)

	cancelled := holder.post("/api/v1/holder/sessions/current/cancel", nil).must(t, http.StatusOK)
	if cancelled.str("state") != "CANCELLED" {
		t.Fatalf("after cancelling: %s", cancelled.raw)
	}
	if v := projection(); v.str("status") != "NOT_COMPLETED" || v.str("coarse_reason") != "HOLDER_DID_NOT_COMPLETE" {
		t.Fatalf("the relier's view of a cancelled transfer: %s", v.raw)
	}
	holder.get("/api/v1/holder/sessions/current").must(t, http.StatusUnauthorized)
}

// The holder channel answers to a holder session and nothing else. A wrong
// code is the same NOT_FOUND as any other failure. Code redemptions are
// limited per source, and when the limiter cannot count, nothing is redeemed
// (T-CA-03).
func TestTheHolderChannelIsItsOwn(t *testing.T) {
	w := newWorld(t)
	relier := w.stack.RelyingTenant(t)
	rp := client{t, w.srv, w.stack.Key(t, relier, auth.RoleRelier)}
	anon := holderClient{t: t, srv: w.srv}

	anon.get("/api/v1/holder/sessions/current").must(t, http.StatusUnauthorized)
	holderClient{t: t, srv: w.srv, cookie: "made-up"}.get("/api/v1/holder/sessions/current").must(t, http.StatusUnauthorized)
	// A tenant key opens no holder route.
	rp.get("/api/v1/holder/sessions/current").must(t, http.StatusUnauthorized)
	if r := anon.do(http.MethodPost, "/api/v1/holder/sessions", map[string]any{"request_code": "AAAA-AAAAAA"}, ""); r.str("code") != "IDEMPOTENCY_KEY_REQUIRED" {
		t.Fatalf("a holder request without an Idempotency-Key: %s", r.raw)
	}
	wrong := anon.post("/api/v1/holder/sessions", map[string]any{"request_code": "AAAA-AAAAAA"}).must(t, http.StatusNotFound)
	unknown := anon.post("/api/v1/holder/sessions", map[string]any{"request_code": rpNonce()}).must(t, http.StatusNotFound)
	if wrong.str("message") != unknown.str("message") || wrong.str("code") != "NOT_FOUND" {
		t.Fatalf("two failures answered differently:\n%s\n%s", wrong.raw, unknown.raw)
	}

	// The limit counts every redemption from a source, right or wrong.
	for range api.RedemptionsPerSource - 2 {
		anon.post("/api/v1/holder/sessions", map[string]any{"request_code": "AAAA-AAAAAA"})
	}
	anon.post("/api/v1/holder/sessions", map[string]any{"request_code": "AAAA-AAAAAA"}).must(t, http.StatusTooManyRequests)

	fresh := newWorld(t)
	fresh.stack.Limiter.Down = true
	rp2 := client{t, fresh.srv, fresh.stack.Key(t, fresh.stack.RelyingTenant(t), auth.RoleRelier)}
	created := rp2.post("/api/v1/credential-transfer-sessions", map[string]any{
		"purpose_code": "ACCOUNT_OPENING", "requested_claims": []string{"legal_name"}, "min_assurance": "AL1", "rp_nonce": rpNonce(),
	}).must(t, http.StatusCreated)
	qr, _ := codeOf(created, "request_code")
	if _, r := open(t, fresh.srv, qr); r.status != http.StatusServiceUnavailable {
		t.Fatalf("with the limiter down a code was redeemed: %d %s", r.status, r.raw)
	}
	fresh.stack.Limiter.Down = false
	if _, r := open(t, fresh.srv, qr); r.status != http.StatusCreated {
		t.Fatalf("the code, once the limiter is back: %d %s", r.status, r.raw)
	}
}
