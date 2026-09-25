package api_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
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
	// csrf is the token the holder's page was given; every change carries it.
	csrf string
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
	if h.csrf != "" {
		req.Header.Set(api.HolderCSRFHeader, h.csrf)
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
			return holderClient{t: t, srv: srv, cookie: c.Value, csrf: res.str("csrf_token")}, res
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

// §34.2 E over HTTP: the holder reads the platform's consent text on the
// platform's own origin and confirms it by its digest. A change that does not
// carry the session's token is refused, and so is one from a holder the
// platform has not carried as far as the step needs (the first route that
// needs more than ENGAGED). The relier learns nothing of any of it.
func TestTheHolderConsentsOverTheAPI(t *testing.T) {
	w := newWorld(t)
	bank := w.stack.IssuingTenant(t, false)
	w.agents.Add(t, bank.InstitutionID, "dev", bank.CredentialKey, bank.StatusKey)
	admin := client{t, w.srv, w.stack.Key(t, bank.Tenant, auth.RoleIssuerAdmin)}
	cred, _ := w.stack.IssuedBound(t, bank, "api-consent-"+uuid.NewString()[:8])
	rp := client{t, w.srv, w.stack.Key(t, w.stack.RelyingTenant(t), auth.RoleRelier)}

	shared := admin.post("/api/v1/credentials/"+cred.String()+"/share-codes", nil).must(t, http.StatusCreated)
	shareQR, _ := codeOf(shared, "share_code")
	created := rp.post("/api/v1/credential-transfer-sessions", map[string]any{
		"purpose_code": "ACCOUNT_OPENING", "requested_claims": []string{"subject_token"}, "min_assurance": "AL1",
		"rp_nonce": rpNonce(),
	}).must(t, http.StatusCreated)
	transferID := created.str("presentation_id")
	requestQR, _ := codeOf(created, "request_code")
	holder, opened := open(t, w.srv, requestQR)
	opened.must(t, http.StatusCreated)

	// A holder who has not chosen a credential is not shown a consent. The
	// exact message is the gateway's own, not the service's: the refusal comes
	// before the handler runs, from the route's scope.
	if r := holder.get("/api/v1/holder/sessions/current/consent"); r.status != http.StatusForbidden ||
		r.str("code") != "FORBIDDEN" || r.str("message") != "this step needs a holder session at SELECTED" {
		t.Fatalf("a holder at ENGAGED read a consent: %d %s", r.status, r.raw)
	}
	holder.post("/api/v1/holder/sessions/current/credential-selection", map[string]any{"share_code": shareQR}).
		must(t, http.StatusOK)
	w.stack.Validate(t, uuid.MustParse(transferID), bank.ID)

	view := holder.get("/api/v1/holder/sessions/current/consent").must(t, http.StatusOK)
	digest := view.str("rendered_text_digest")
	if view.str("state") != "REQUESTED" || view.str("recipient_name") != "Relying Bank" ||
		view.str("provider_name") != "Issuing Bank" || digest == "" ||
		!strings.Contains(view.str("text"), "Relying Bank asks to receive information about you") {
		t.Fatalf("the consent the holder is shown: %s", view.raw)
	}

	// Without the session's token — a page on another origin, holding only the
	// cookie — nothing changes.
	noToken := holder
	noToken.csrf = ""
	if r := noToken.post("/api/v1/holder/sessions/current/consent", map[string]any{
		"decision": "CAPTURE", "rendered_text_digest": digest,
	}); r.status != http.StatusForbidden || r.body["details"].(map[string]any)["reason_code"] != "CSRF_TOKEN_INVALID" {
		t.Fatalf("a change without the session's token: %d %s", r.status, r.raw)
	}
	wrongToken := holder
	wrongToken.csrf = digest
	wrongToken.post("/api/v1/holder/sessions/current/consent", map[string]any{
		"decision": "CAPTURE", "rendered_text_digest": digest,
	}).must(t, http.StatusForbidden)

	// Confirming other text than was shown is refused.
	if r := holder.post("/api/v1/holder/sessions/current/consent", map[string]any{
		"decision": "CAPTURE", "rendered_text_digest": "not-the-text",
	}); r.status != http.StatusUnprocessableEntity ||
		r.body["details"].(map[string]any)["reason_code"] != "CONSENT_TEXT_MISMATCH" {
		t.Fatalf("a confirmation of other text: %d %s", r.status, r.raw)
	}

	confirmed := holder.post("/api/v1/holder/sessions/current/consent", map[string]any{
		"decision": "CAPTURE", "rendered_text_digest": digest,
	}).must(t, http.StatusOK)
	if confirmed.str("state") != "CONSENT_CAPTURED" {
		t.Fatalf("after confirming: %s", confirmed.raw)
	}
	if after := holder.get("/api/v1/holder/sessions/current/consent").must(t, http.StatusOK); after.str("state") != "CAPTURED" {
		t.Fatalf("the consent after confirming: %s", after.raw)
	}
	// Revoking is for a verified holder, which this one is not yet.
	holder.post("/api/v1/holder/sessions/current/consent:revoke", nil).must(t, http.StatusForbidden)

	if v := rp.get("/api/v1/credential-transfer-sessions/"+transferID).must(t, http.StatusOK); v.str("status") != "IN_PROGRESS" ||
		strings.Contains(string(v.raw), bank.InstitutionID.String()) || strings.Contains(string(v.raw), "CONSENT") {
		t.Fatalf("the relier's view after the holder consented: %s", v.raw)
	}
}

// The holder's page is the platform's own, on the platform's origin, under the
// holder channel's headers — and it is a development page: it loads its script
// from that same origin and nowhere else.
func TestTheDevelopmentHolderPageIsServed(t *testing.T) {
	w := newWorld(t)
	page := holderClient{t: t, srv: w.srv}.get("/holder/").must(t, http.StatusOK)
	body := string(page.raw)
	for header, want := range map[string]string{
		"Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff",
		"Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
	} {
		if !strings.Contains(page.header.Get(header), want) {
			t.Errorf("%s is %q", header, page.header.Get(header))
		}
	}
	if !strings.Contains(body, "<title>uKYC — your permission</title>") || !strings.Contains(body, `src="page.js"`) {
		t.Fatalf("the page served: %s", body)
	}
	if strings.Contains(body, "http://") || strings.Contains(body, "https://") {
		t.Fatalf("the holder's page reaches off its own origin: %s", body)
	}
	script := holderClient{t: t, srv: w.srv}.get("/holder/page.js").must(t, http.StatusOK)
	if !strings.Contains(string(script.raw), "X-UKYC-Holder-CSRF") {
		t.Fatal("the page makes changes without the session's token")
	}
}

// Outside dev the page does not exist: a deployment brings its own front end,
// and this one is a stand-in.
func TestTheDevelopmentHolderPageIsDevOnly(t *testing.T) {
	page := api.HolderPage("prod", slog.New(slog.NewTextHandler(io.Discard, nil)))
	rec := httptest.NewRecorder()
	page.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/holder/", nil))
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "<html") {
		t.Fatalf("outside dev the page answered %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Errorf("the refusal lacks the channel's headers: %v", rec.Header())
	}
}

// §34.2 E over HTTP, to the end of holder verification: the holder asks for a
// challenge, answers it with one capture, and the platform verifies both that
// a live person was there and that they are the holder. Only then does the
// relier learn that a holder was verified, and by which institution — and it
// never learns anything of the capture.
func TestTheHolderIsVerifiedOverTheAPI(t *testing.T) {
	w := newWorld(t)
	bank := w.stack.IssuingTenant(t, false)
	w.agents.Add(t, bank.InstitutionID, "dev", bank.CredentialKey, bank.StatusKey)
	admin := client{t, w.srv, w.stack.Key(t, bank.Tenant, auth.RoleIssuerAdmin)}
	person := "api-verified-" + uuid.NewString()[:8]
	cred, _ := w.stack.IssuedBound(t, bank, person)
	rp := client{t, w.srv, w.stack.Key(t, w.stack.RelyingTenant(t), auth.RoleRelier)}

	shared := admin.post("/api/v1/credentials/"+cred.String()+"/share-codes", nil).must(t, http.StatusCreated)
	shareQR, _ := codeOf(shared, "share_code")
	created := rp.post("/api/v1/credential-transfer-sessions", map[string]any{
		"purpose_code": "ACCOUNT_OPENING", "requested_claims": []string{"subject_token"}, "min_assurance": "AL1",
		"rp_nonce": rpNonce(),
	}).must(t, http.StatusCreated)
	transferID := created.str("presentation_id")
	requestQR, _ := codeOf(created, "request_code")
	holder, _ := open(t, w.srv, requestQR)
	holder.post("/api/v1/holder/sessions/current/credential-selection", map[string]any{"share_code": shareQR}).
		must(t, http.StatusOK)
	w.stack.Validate(t, uuid.MustParse(transferID), bank.ID)
	consent := holder.get("/api/v1/holder/sessions/current/consent").must(t, http.StatusOK)
	holder.post("/api/v1/holder/sessions/current/consent", map[string]any{
		"decision": "CAPTURE", "rendered_text_digest": consent.str("rendered_text_digest"),
	}).must(t, http.StatusOK)

	// A capture before there is a challenge answers nothing.
	holder.post("/api/v1/holder/sessions/current/captures", map[string]any{
		"challenge_id": uuid.NewString(), "server_nonce": rpNonce(), "visual_code": "ABCD",
		"capture_ref": person + ":capture:" + uuid.NewString(), "capture_digest": rpNonce() + rpNonce(), "duration_ms": 5000,
	}).must(t, http.StatusUnprocessableEntity)

	challenge := holder.post("/api/v1/holder/sessions/current/challenges", nil).must(t, http.StatusCreated)
	if challenge.str("visual_code") == "" || challenge.str("server_nonce") == "" || challenge.str("challenge_id") == "" {
		t.Fatalf("the challenge: %s", challenge.raw)
	}
	if v := rp.get("/api/v1/credential-transfer-sessions/"+transferID).must(t, http.StatusOK); v.str("status") != "IN_PROGRESS" {
		t.Fatalf("the relier's view while the holder is being verified: %s", v.raw)
	}

	ref := person + ":capture:" + uuid.NewString()
	sum := sha256.Sum256([]byte(ref))
	verified := holder.post("/api/v1/holder/sessions/current/captures", map[string]any{
		"challenge_id": challenge.str("challenge_id"), "server_nonce": challenge.str("server_nonce"),
		"visual_code": challenge.str("visual_code"), "capture_ref": ref,
		"capture_digest": base64.RawURLEncoding.EncodeToString(sum[:]), "duration_ms": 5000,
	}).must(t, http.StatusOK)
	if verified.str("state") != "HOLDER_VERIFIED" || verified.str("scope") != "VERIFIED_HOLDER" {
		t.Fatalf("after the capture: %s", verified.raw)
	}

	view := rp.get("/api/v1/credential-transfer-sessions/"+transferID).must(t, http.StatusOK)
	if view.str("status") != "HOLDER_VERIFIED" || view.str("issuer_institution_id") != bank.InstitutionID.String() {
		t.Fatalf("the relier's view after verification: %s", view.raw)
	}
	for _, leak := range []string{ref, person, challenge.str("visual_code"), challenge.str("server_nonce")} {
		if strings.Contains(string(view.raw), leak) {
			t.Errorf("the relier's view names %q", leak)
		}
	}

	// Now that the platform has verified them, the holder can still take their
	// consent back.
	revoked := holder.post("/api/v1/holder/sessions/current/consent:revoke", nil).must(t, http.StatusOK)
	if revoked.str("state") != "CONSENT_REVOKED" {
		t.Fatalf("after revoking: %s", revoked.raw)
	}
}

// §34.2 D and E to the end: the relier retrieves what it was authorized to
// receive, and the holder can still take the consent back afterwards. What the
// relier already holds stays its own; nothing more is delivered on it.
func TestTheRelierRetrievesTheDeliveryOverTheAPI(t *testing.T) {
	w := newWorld(t)
	bank := w.stack.IssuingTenant(t, false)
	w.agents.Add(t, bank.InstitutionID, "dev", bank.CredentialKey, bank.StatusKey)
	admin := client{t, w.srv, w.stack.Key(t, bank.Tenant, auth.RoleIssuerAdmin)}
	person := "api-delivered-" + uuid.NewString()[:8]
	cred, _ := w.stack.IssuedBound(t, bank, person)
	relier := w.stack.RelyingTenant(t)
	rp := client{t, w.srv, w.stack.Key(t, relier, auth.RoleRelier)}

	shared := admin.post("/api/v1/credentials/"+cred.String()+"/share-codes", nil).must(t, http.StatusCreated)
	shareQR, _ := codeOf(shared, "share_code")
	created := rp.post("/api/v1/credential-transfer-sessions", map[string]any{
		"purpose_code": "ACCOUNT_OPENING", "requested_claims": []string{"subject_token"}, "min_assurance": "AL1",
		"rp_nonce": rpNonce(),
	}).must(t, http.StatusCreated)
	transferID := created.str("presentation_id")
	requestQR, _ := codeOf(created, "request_code")
	holder, _ := open(t, w.srv, requestQR)
	holder.post("/api/v1/holder/sessions/current/credential-selection", map[string]any{"share_code": shareQR}).
		must(t, http.StatusOK)
	w.stack.Validate(t, uuid.MustParse(transferID), bank.ID)
	consent := holder.get("/api/v1/holder/sessions/current/consent").must(t, http.StatusOK)
	holder.post("/api/v1/holder/sessions/current/consent", map[string]any{
		"decision": "CAPTURE", "rendered_text_digest": consent.str("rendered_text_digest"),
	}).must(t, http.StatusOK)
	challenge := holder.post("/api/v1/holder/sessions/current/challenges", nil).must(t, http.StatusCreated)
	ref := person + ":capture:" + uuid.NewString()
	sum := sha256.Sum256([]byte(ref))
	holder.post("/api/v1/holder/sessions/current/captures", map[string]any{
		"challenge_id": challenge.str("challenge_id"), "server_nonce": challenge.str("server_nonce"),
		"visual_code": challenge.str("visual_code"), "capture_ref": ref,
		"capture_digest": base64.RawURLEncoding.EncodeToString(sum[:]), "duration_ms": 5000,
	}).must(t, http.StatusOK)

	// Nothing to retrieve until the platform has decided and authorized.
	rp.post("/api/v1/credential-transfer-sessions/"+transferID+"/delivery:retrieve", nil).must(t, http.StatusNotFound)
	w.stack.Deliver(t, uuid.MustParse(transferID))

	delivery := rp.post("/api/v1/credential-transfer-sessions/"+transferID+"/delivery:retrieve", nil).
		must(t, http.StatusOK)
	claims, _ := delivery.body["claims"].([]any)
	if len(claims) != 1 {
		t.Fatalf("the delivery: %s", delivery.raw)
	}
	claim, _ := claims[0].(map[string]any)
	if claim["name"] != "subject_token" || claim["value"] != person || claim["salt"] == "" {
		t.Fatalf("the delivered claim: %v", claim)
	}
	if delivery.str("issuer_institution_id") != bank.InstitutionID.String() {
		t.Fatalf("the delivery names issuer %s", delivery.str("issuer_institution_id"))
	}
	for _, object := range []string{"credential", "issuance_receipt", "presentation_receipt"} {
		m, _ := delivery.body[object].(map[string]any)
		if m["sig"] == "" || m["signed"] == nil {
			t.Fatalf("the delivery's %s: %v", object, m)
		}
	}
	verification, _ := delivery.body["holder_verification"].(map[string]any)
	if verification["liveness"] != "PASS" || verification["holder_match"] != "PASS" {
		t.Fatalf("the holder summary: %v", verification)
	}
	// No score, tier, distance or similarity is anywhere in it — the
	// credential's own provenance names a scoring engine version, which is a
	// version and not a score.
	for _, forbidden := range []string{`"score":`, `"tier":`, `"distance":`, `"similarity":`, `"ppm":`} {
		if strings.Contains(string(delivery.raw), forbidden) {
			t.Fatalf("the delivery carries %s: %s", forbidden, delivery.raw)
		}
	}
	if verification["verified_at"] == nil || !strings.Contains(verification["verified_at"].(string), "T") {
		t.Fatalf("the holder summary's time is not an RFC 3339 time: %v", verification["verified_at"])
	}

	// Another relier retrieves nothing, and is told nothing.
	stranger := client{t, w.srv, w.stack.Key(t, w.stack.RelyingTenant(t), auth.RoleRelier)}
	stranger.post("/api/v1/credential-transfer-sessions/"+transferID+"/delivery:retrieve", nil).must(t, http.StatusNotFound)

	// The holder withdraws afterwards: the claims the relier holds stay, and
	// the transfer says what happened.
	withdrawn := holder.post("/api/v1/holder/sessions/current/consent:withdraw", nil).must(t, http.StatusOK)
	if withdrawn.str("state") != "DELIVERED" {
		t.Fatalf("after withdrawing: %s", withdrawn.raw)
	}
	again := rp.post("/api/v1/credential-transfer-sessions/"+transferID+"/delivery:retrieve", nil).must(t, http.StatusOK)
	if len(again.body["claims"].([]any)) != 1 {
		t.Fatalf("the relier's own copy after withdrawal: %s", again.raw)
	}
}

// §34.2 F over HTTP, and §35: a relier reads the consent it was given once the
// holder is verified, and nobody else reads it. And Valkey is an accounting
// device, not an authority: with it down, codes cannot be redeemed — that
// fails closed — while everything that does not depend on counting carries on.
func TestTheConsentRecordAndAValkeyOutage(t *testing.T) {
	w := newWorld(t)
	bank := w.stack.IssuingTenant(t, false)
	w.agents.Add(t, bank.InstitutionID, "dev", bank.CredentialKey, bank.StatusKey)
	admin := client{t, w.srv, w.stack.Key(t, bank.Tenant, auth.RoleIssuerAdmin)}
	person := "api-consent-record-" + uuid.NewString()[:8]
	cred, _ := w.stack.IssuedBound(t, bank, person)
	relier := w.stack.RelyingTenant(t)
	rp := client{t, w.srv, w.stack.Key(t, relier, auth.RoleRelier)}

	shared := admin.post("/api/v1/credentials/"+cred.String()+"/share-codes", nil).must(t, http.StatusCreated)
	shareQR, _ := codeOf(shared, "share_code")
	created := rp.post("/api/v1/credential-transfer-sessions", map[string]any{
		"purpose_code": "ACCOUNT_OPENING", "requested_claims": []string{"subject_token"}, "min_assurance": "AL1",
		"rp_nonce": rpNonce(),
	}).must(t, http.StatusCreated)
	transferID := created.str("presentation_id")
	requestQR, _ := codeOf(created, "request_code")
	holder, _ := open(t, w.srv, requestQR)
	holder.post("/api/v1/holder/sessions/current/credential-selection", map[string]any{"share_code": shareQR}).
		must(t, http.StatusOK)
	w.stack.Validate(t, uuid.MustParse(transferID), bank.ID)
	consent := holder.get("/api/v1/holder/sessions/current/consent").must(t, http.StatusOK)
	consentID := consent.str("consent_id")

	// Before the holder is verified, the relier reads nothing: a consent it
	// could read would tell it the credential validated.
	rp.get("/api/v1/consents/"+consentID).must(t, http.StatusNotFound)

	// Valkey goes down. Codes cannot be redeemed — nothing is spent that
	// cannot be counted — but the steps that need no counting carry on.
	w.stack.Limiter.Down = true
	holder.post("/api/v1/holder/sessions/current/consent", map[string]any{
		"decision": "CAPTURE", "rendered_text_digest": consent.str("rendered_text_digest"),
	}).must(t, http.StatusOK)
	challenge := holder.post("/api/v1/holder/sessions/current/challenges", nil).must(t, http.StatusCreated)
	ref := person + ":capture:" + uuid.NewString()
	sum := sha256.Sum256([]byte(ref))
	holder.post("/api/v1/holder/sessions/current/captures", map[string]any{
		"challenge_id": challenge.str("challenge_id"), "server_nonce": challenge.str("server_nonce"),
		"visual_code": challenge.str("visual_code"), "capture_ref": ref,
		"capture_digest": base64.RawURLEncoding.EncodeToString(sum[:]), "duration_ms": 5000,
	}).must(t, http.StatusOK)
	if _, opened := open(t, w.srv, requestQR); opened.status != http.StatusServiceUnavailable {
		t.Fatalf("a code was redeemed with the limiter down: %d", opened.status)
	}
	w.stack.Limiter.Down = false

	// Now the relier reads the consent it was given, and no one else does.
	record := rp.get("/api/v1/consents/"+consentID).must(t, http.StatusOK)
	if record.str("consent_type") != "TRANSFER_DISCLOSURE" || record.str("state") != "GRANTED" ||
		record.str("purpose_code") != "ACCOUNT_OPENING" || record.str("presentation_id") != transferID {
		t.Fatalf("the consent record: %s", record.raw)
	}
	if record.str("rendered_text_digest") != consent.str("rendered_text_digest") {
		t.Fatalf("the digest the relier reads is not the one the holder saw: %s", record.raw)
	}
	if strings.Contains(string(record.raw), person) {
		t.Fatalf("the consent record names the person: %s", record.raw)
	}
	// The issuing bank, which may read its own consents, does not find this
	// one: it is not a party to it.
	issuerReader := client{t, w.srv, w.stack.Key(t, bank.Tenant, auth.RoleOnboarding)}
	issuerReader.get("/api/v1/consents/"+consentID).must(t, http.StatusNotFound)
	stranger := client{t, w.srv, w.stack.Key(t, w.stack.RelyingTenant(t), auth.RoleRelier)}
	stranger.get("/api/v1/consents/"+consentID).must(t, http.StatusNotFound)
}
