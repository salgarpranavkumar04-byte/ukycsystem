package api_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/checkpoint"
	"ukyc/services/api-gateway/internal/testenv"
)

type client struct {
	t   *testing.T
	srv *httptest.Server
	key string
}

type response struct {
	status int
	header http.Header
	body   map[string]any
	raw    []byte
}

func (c client) do(method, path string, body any, idempotencyKey string) response {
	c.t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.t.Fatalf("encode: %v", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.srv.URL+path, reader)
	if err != nil {
		c.t.Fatalf("request: %v", err)
	}
	if c.key != "" {
		req.Header.Set("Authorization", "Bearer "+c.key)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	res, err := c.srv.Client().Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(res.Body)
	out := response{status: res.StatusCode, header: res.Header, raw: raw}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func (c client) get(path string) response { return c.do(http.MethodGet, path, nil, "") }

func (c client) post(path string, body any) response {
	return c.do(http.MethodPost, path, body, "idem-"+uuid.NewString())
}

func (r response) must(t *testing.T, status int) response {
	t.Helper()
	if r.status != status {
		t.Fatalf("status %d, want %d: %s", r.status, status, r.raw)
	}
	return r
}

func (r response) str(field string) string {
	s, _ := r.body[field].(string)
	return s
}

type world struct {
	stack      *testenv.Stack
	agents     *testenv.Agents
	tenant     testenv.Tenant
	srv        *httptest.Server
	onboarding client
	reviewer   client
	admin      client
	auditor    client
}

func newWorld(t *testing.T) *world {
	t.Helper()
	s := testenv.New(t)
	w := &world{stack: s, tenant: s.Tenant(t)}
	w.agents = s.Issuing(t)
	w.srv = s.Server(t)
	w.onboarding = client{t, w.srv, s.Key(t, w.tenant, auth.RoleOnboarding)}
	w.reviewer = client{t, w.srv, s.Key(t, w.tenant, auth.RoleReviewer)}
	w.admin = client{t, w.srv, s.Key(t, w.tenant, auth.RoleIssuerAdmin)}
	w.auditor = client{t, w.srv, s.Key(t, w.tenant, auth.RoleAuditReader)}
	return w
}

// onboard opens a session and pulls a document, leaving it waiting for a capture.
func (w *world) toCapture(t *testing.T, person string) string {
	t.Helper()
	created := w.onboarding.post("/api/v1/verification-sessions", map[string]any{"subtype": "INITIAL"}).must(t, http.StatusCreated)
	session := created.str("session_id")
	if created.str("state") != "CREATED" || created.str("waiting_for") != "DOCUMENT" || created.str("block_id") == "" {
		t.Fatalf("created session %s", created.raw)
	}
	w.onboarding.post("/api/v1/verification-sessions/"+session+"/consents", map[string]any{
		"consent_type": "SOURCE_DOCUMENT_FETCH", "text_version": "fetch-v1", "valid_until": "2099-01-01T00:00:00Z",
	}).must(t, http.StatusCreated)
	doc := w.onboarding.post("/api/v1/verification-sessions/"+session+"/ovd-sources", map[string]any{
		"subject_ref": person, "document_type": "DRIVING_LICENCE",
	}).must(t, http.StatusCreated)
	if doc.str("state") != "VERIFYING" || strings.Contains(string(doc.raw), person) {
		t.Fatalf("pulled document %s", doc.raw)
	}
	w.stack.Drive(t, w.tenant, uuid.MustParse(session))
	if got := w.onboarding.get("/api/v1/verification-sessions/"+session).must(t, http.StatusOK); got.str("waiting_for") != "CAPTURE" {
		t.Fatalf("after the document stage: %s", got.raw)
	}
	return session
}

func TestTheAPIRefusesBeforeItDoesAnythingElse(t *testing.T) {
	w := newWorld(t)
	anon := client{t, w.srv, ""}
	bogus := client{t, w.srv, "ukyc_dev_AAAAAAAAAAAAAAAAAAAAAA_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}

	anon.post("/api/v1/verification-sessions", map[string]any{"subtype": "INITIAL"}).must(t, http.StatusUnauthorized)
	bogus.get("/api/v1/verification-sessions/"+uuid.NewString()).must(t, http.StatusUnauthorized)
	// Authentication comes before parameter validation: a malformed id tells an
	// anonymous caller nothing.
	anon.get("/api/v1/verification-sessions/not-a-uuid").must(t, http.StatusUnauthorized)
	anon.get("/healthz").must(t, http.StatusOK)

	w.reviewer.post("/api/v1/verification-sessions", map[string]any{"subtype": "INITIAL"}).must(t, http.StatusForbidden)
	missing := w.onboarding.do(http.MethodPost, "/api/v1/verification-sessions", map[string]any{"subtype": "INITIAL"}, "")
	if missing.status != http.StatusBadRequest || missing.str("code") != "IDEMPOTENCY_KEY_REQUIRED" {
		t.Fatalf("a mutation without an Idempotency-Key: %d %s", missing.status, missing.raw)
	}
	unknown := w.onboarding.get("/api/v1/nothing-here")
	if unknown.status != http.StatusNotFound || unknown.str("request_id") == "" {
		t.Fatalf("an unknown route: %d %s", unknown.status, unknown.raw)
	}
}

func TestAnInstitutionOnboardsACustomerOverTheAPI(t *testing.T) {
	w := newWorld(t)
	session := w.toCapture(t, "api-person-"+uuid.NewString()[:8])

	w.onboarding.post("/api/v1/verification-sessions/"+session+"/captures", map[string]any{
		"capture_ref": "api-capture:capture:" + uuid.NewString(),
	}).must(t, http.StatusAccepted)
	w.stack.Drive(t, w.tenant, uuid.MustParse(session))

	got := w.onboarding.get("/api/v1/verification-sessions/"+session).must(t, http.StatusOK)
	decision, _ := got.body["decision"].(map[string]any)
	if got.str("state") != "VERIFIED" || decision["outcome"] != "VERIFIED" || decision["policy_version"] != "policy-v1.0.0" {
		t.Fatalf("session %s", got.raw)
	}

	checks := w.reviewer.get("/api/v1/verification-sessions/"+session+"/checks").must(t, http.StatusOK)
	list, _ := checks.body["checks"].([]any)
	if len(list) < 6 {
		t.Fatalf("checks %s", checks.raw)
	}
	for _, c := range list {
		if c.(map[string]any)["result"] != "PASS" {
			t.Fatalf("a check did not pass: %v", c)
		}
	}
	if strings.Contains(string(checks.raw), "signals") || strings.Contains(string(checks.raw), "ppm") {
		t.Fatalf("the check list exposes evidence signals: %s", checks.raw)
	}

	block := w.onboarding.get("/api/v1/identity-blocks/"+got.str("block_id")).must(t, http.StatusOK)
	if block.str("state") != "ACTIVE" {
		t.Fatalf("block %s", block.raw)
	}
	w.onboarding.post("/api/v1/identity-blocks/"+got.str("block_id")+"/claims:read", map[string]any{"purpose_of_use": "CDD_REVIEW"}).
		must(t, http.StatusForbidden)
	claims := w.reviewer.post("/api/v1/identity-blocks/"+got.str("block_id")+"/claims:read", map[string]any{"purpose_of_use": "CDD_REVIEW"}).
		must(t, http.StatusOK)
	if !strings.HasPrefix(claims.str("subject_token"), "api-person-") {
		t.Fatalf("claims %s", claims.raw)
	}

	// The reviewer's read is on the chain, under its purpose of use.
	var reads int
	if err := w.stack.Pool.QueryRow(context.Background(), `
		SELECT count(*) FROM audit_records WHERE tenant_id = $1 AND audit_type = 'DEK_UNWRAPPED' AND 'USE_CDD_REVIEW' = ANY(reason_codes)`,
		w.tenant.ID).Scan(&reads); err != nil || reads == 0 {
		t.Fatalf("%d CDD_REVIEW unwraps audited (%v)", reads, err)
	}
}

func TestARetriedRequestIsAnsweredFromTheRecord(t *testing.T) {
	w := newWorld(t)
	key := "retry-" + uuid.NewString()
	first := w.onboarding.do(http.MethodPost, "/api/v1/verification-sessions", map[string]any{"subtype": "INITIAL"}, key).must(t, http.StatusCreated)
	again := w.onboarding.do(http.MethodPost, "/api/v1/verification-sessions", map[string]any{"subtype": "INITIAL"}, key).must(t, http.StatusCreated)
	if again.str("session_id") != first.str("session_id") || again.header.Get("Idempotent-Replay") != "true" {
		t.Fatalf("a retry opened %s after %s", again.str("session_id"), first.str("session_id"))
	}
	reused := w.onboarding.do(http.MethodPost, "/api/v1/verification-sessions", map[string]any{"subtype": "CDD_REFRESH"}, key)
	if reused.status != http.StatusUnprocessableEntity || reused.str("code") != "IDEMPOTENCY_KEY_REUSED" {
		t.Fatalf("a reused key with another body: %d %s", reused.status, reused.raw)
	}
}

func TestAReviewerResolvesASessionOverTheAPI(t *testing.T) {
	w := newWorld(t)
	w.stack.Script.Set(verification.EvidenceLiveness, "*", verification.ResultUnknown, verification.ReasonInconclusiveSignal)
	session := w.toCapture(t, "review-person-"+uuid.NewString()[:8])
	w.onboarding.post("/api/v1/verification-sessions/"+session+"/captures", map[string]any{
		"capture_ref": "review:capture:" + uuid.NewString(),
	}).must(t, http.StatusAccepted)
	w.stack.Drive(t, w.tenant, uuid.MustParse(session))

	inReview := w.reviewer.get("/api/v1/verification-sessions/"+session).must(t, http.StatusOK)
	if inReview.str("state") != "MANUAL_REVIEW" || inReview.str("waiting_for") != "REVIEWER" || inReview.str("review_due_at") == "" {
		t.Fatalf("session %s", inReview.raw)
	}

	path := "/api/v1/verification-sessions/" + session + "/manual-review-resolutions"
	w.onboarding.post(path, map[string]any{"resolution": "VERIFIED", "reason_codes": []string{"LOOKS_FINE"}}).must(t, http.StatusForbidden)
	noReason := w.reviewer.post(path, map[string]any{"resolution": "VERIFIED"})
	if noReason.status != http.StatusUnprocessableEntity {
		t.Fatalf("a resolution without reasons: %d %s", noReason.status, noReason.raw)
	}
	resolved := w.reviewer.post(path, map[string]any{"resolution": "VERIFIED", "reason_codes": []string{"MANUAL_LIVENESS_REVIEW"}}).
		must(t, http.StatusOK)
	decision, _ := resolved.body["decision"].(map[string]any)
	if resolved.str("state") != "VERIFIED" || decision["decision_type"] != "MANUAL_REVIEW_RESOLUTION" {
		t.Fatalf("after resolution %s", resolved.raw)
	}
	w.reviewer.post(path, map[string]any{"resolution": "REJECTED", "reason_codes": []string{"CHANGED_MIND"}}).must(t, http.StatusConflict)
}

func TestAnInstitutionManagesItsBlocksOverTheAPI(t *testing.T) {
	w := newWorld(t)
	session := w.toCapture(t, "block-person-"+uuid.NewString()[:8])
	w.onboarding.post("/api/v1/verification-sessions/"+session+"/captures", map[string]any{"capture_ref": "b:capture:" + uuid.NewString()}).
		must(t, http.StatusAccepted)
	w.stack.Drive(t, w.tenant, uuid.MustParse(session))
	block := w.onboarding.get("/api/v1/verification-sessions/"+session).must(t, http.StatusOK).str("block_id")
	base := "/api/v1/identity-blocks/" + block

	w.onboarding.post(base+"/suspend", map[string]any{"reason_code": "FRAUD_INVESTIGATION"}).must(t, http.StatusForbidden)
	if s := w.admin.post(base+"/suspend", map[string]any{"reason_code": "FRAUD_INVESTIGATION"}).must(t, http.StatusOK); s.str("state") != "SUSPENDED" {
		t.Fatalf("suspend: %s", s.raw)
	}
	w.admin.post(base+"/suspend", map[string]any{"reason_code": "FRAUD_INVESTIGATION"}).must(t, http.StatusConflict)
	if bad := w.admin.post(base+"/reinstate", map[string]any{"reason_code": "cleared"}); bad.status != http.StatusUnprocessableEntity ||
		!strings.Contains(string(bad.raw), "LIFECYCLE_REASON_REQUIRED") {
		t.Fatalf("a lower-case reason code: %d %s", bad.status, bad.raw)
	}
	w.admin.post(base+"/reinstate", map[string]any{"reason_code": "CLEARED"}).must(t, http.StatusOK)
	if c := w.admin.post(base+"/close", map[string]any{"reason_code": "RELATIONSHIP_ENDED"}).must(t, http.StatusOK); c.str("state") != "CLOSED" {
		t.Fatalf("close: %s", c.raw)
	}
}

func TestAnInstitutionHoldsAndVerifiesItsAuditCheckpoints(t *testing.T) {
	w := newWorld(t)
	w.onboarding.post("/api/v1/verification-sessions", map[string]any{"subtype": "INITIAL"}).must(t, http.StatusCreated)
	w.auditor.get("/api/v1/audit/checkpoints/latest").must(t, http.StatusNotFound)
	if _, _, err := w.stack.Checkpoints.Issue(context.Background(), w.tenant.ID); err != nil {
		t.Fatalf("Issue: %v", err)
	}
	w.onboarding.get("/api/v1/audit/checkpoints/latest").must(t, http.StatusForbidden)
	latest := w.auditor.get("/api/v1/audit/checkpoints/latest").must(t, http.StatusOK)

	// The institution verifies it from what the API gave it, against the key it pinned.
	var records []audit.Link
	after := "0"
	for {
		page := w.auditor.get("/api/v1/audit/records?limit=2&after_seq="+after).must(t, http.StatusOK)
		items, _ := page.body["records"].([]any)
		for _, item := range items {
			records = append(records, linkFrom(t, w.tenant.ID.String(), item.(map[string]any)))
		}
		next, ok := page.body["next_after_seq"].(float64)
		if !ok {
			break
		}
		after = jsonNumber(next)
	}
	cp := checkpoint.Checkpoint{
		TenantID: w.tenant.ID, Seq: int64(latest.body["checkpoint_seq"].(float64)), LastSeq: int64(latest.body["last_seq"].(float64)),
		HeadHash: unb64(t, latest.str("head_hash")), SignedBytes: unb64(t, latest.str("signed_bytes")),
		Signature: unb64(t, latest.str("signature")), SignerKeyID: latest.str("signer_key_id"),
	}
	cp.IssuedAt = parseTime(t, latest.str("issued_at"))
	if err := checkpoint.Verify(cp, w.stack.Signer.PublicKey(), records); err != nil {
		t.Fatalf("the institution could not verify its checkpoint from the API: %v", err)
	}

	ackPath := "/api/v1/audit/checkpoints/" + jsonNumber(latest.body["checkpoint_seq"].(float64)) + "/acknowledge"
	wrong := w.auditor.post(ackPath, map[string]any{"head_hash": base64.RawURLEncoding.EncodeToString(make([]byte, 32))})
	if wrong.status != http.StatusUnprocessableEntity {
		t.Fatalf("a wrong head: %d %s", wrong.status, wrong.raw)
	}
	acked := w.auditor.post(ackPath, map[string]any{"head_hash": latest.str("head_hash")}).must(t, http.StatusOK)
	if acked.body["acknowledged"] != true {
		t.Fatalf("acknowledgment %s", acked.raw)
	}
}
