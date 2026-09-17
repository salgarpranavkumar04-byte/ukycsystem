package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestEveryCodeHasAStatus(t *testing.T) {
	for _, c := range Codes() {
		if status, known := c.Status(); !known || status < 400 || status > 599 {
			t.Errorf("code %s maps to status %d (known=%v); every code must be a 4xx or 5xx", c, status, known)
		}
	}
}

func TestOnlyTheRetryableCodesAreRetryable(t *testing.T) {
	// §34.5 marks exactly three retryable. A code wrongly marked retryable
	// tells a client to hammer a request that can never succeed.
	want := map[Code]bool{
		CodeConflict:              true,
		CodeRateLimited:           true,
		CodeDependencyUnavailable: true,
	}
	for _, c := range Codes() {
		if c.Retryable() != want[c] {
			t.Errorf("code %s retryable=%v, want %v", c, c.Retryable(), want[c])
		}
	}
}

func TestCodeTableMatchesTheDesignDocument(t *testing.T) {
	// The table in §34.5 is the contract. If it changes, this fails rather than
	// the two silently disagreeing.
	path := filepath.Join("..", "..", "..", "..", "docs", "phase-1", "12-api-contract.md")
	doc, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("design document not readable from here: %v", err)
	}

	section := string(doc)
	start := strings.Index(section, "### 34.5 Error Codes")
	if start < 0 {
		t.Fatal("§34.5 not found in the API contract document")
	}
	end := strings.Index(section[start+1:], "\n### ")
	if end > 0 {
		section = section[start : start+1+end]
	} else {
		section = section[start:]
	}

	// | 409 | `CONFLICT` | Yes | ... |
	rowRe := regexp.MustCompile(`\|\s*(\d{3})\s*\|\s*` + "`" + `([A-Z_]+)` + "`" + `\s*\|\s*(Yes|No)\s*\|`)
	rows := rowRe.FindAllStringSubmatch(section, -1)
	if len(rows) == 0 {
		t.Fatal("no error-code rows parsed from §34.5")
	}

	for _, row := range rows {
		code := Code(row[2])
		wantStatus := row[1]
		wantRetryable := row[3] == "Yes"

		status, known := code.Status()
		if !known {
			t.Errorf("§34.5 defines %s but the code table does not", code)
			continue
		}
		if got := http.StatusText(status); got == "" {
			t.Errorf("code %s maps to unknown status %d", code, status)
		}
		if gotStatus := status; wantStatus != itoa(gotStatus) {
			t.Errorf("code %s is status %d here, %s in §34.5", code, gotStatus, wantStatus)
		}
		if code.Retryable() != wantRetryable {
			t.Errorf("code %s retryable=%v here, %v in §34.5", code, code.Retryable(), wantRetryable)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestKernelErrorsMapOntoTheHTTPVocabulary(t *testing.T) {
	cases := map[string]struct {
		err  error
		want Code
	}{
		"illegal transition":  {&fsm.Error{Code: fsm.CodeIllegalTransition, Message: "no"}, CodeIllegalTransition},
		"precondition failed": {fsm.PreconditionFailed("CONSENT_NOT_GRANTED", "no"), CodePreconditionFailed},
		"forbidden":           {&fsm.Error{Code: fsm.CodeForbidden, Message: "no"}, CodeForbidden},
		"conflict":            {fsm.Conflict("changed"), CodeConflict},
		"not found":           {fsm.NotFound("gone"), CodeNotFound},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := FromKernel(tc.err)
			if got.Code != tc.want {
				t.Fatalf("mapped to %s, want %s", got.Code, tc.want)
			}
		})
	}
}

func TestAnUnrecognisedErrorBecomesInternalAndItsTextIsNotReturned(t *testing.T) {
	// An error nobody reviewed is exactly the one whose message might name a
	// customer, a file path or a connection string.
	secret := errors.New("pq: password authentication failed for user \"ukyc_app\"")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	Write(rec, req, discard(), secret)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "password") {
		t.Fatalf("the underlying error text was returned to the caller: %s", rec.Body.String())
	}
}

func TestGuardReasonCodesSurviveIntoDetails(t *testing.T) {
	// A caller needs to know which rule refused, and a reason code names a rule
	// rather than data, so it is the one thing safe to pass through.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	Write(rec, req, discard(), fsm.PreconditionFailed("PROOF_OF_POSSESSION_INVALID", "nonce already used"))

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d, want 422", rec.Code)
	}

	var body struct {
		Code      string            `json:"code"`
		Retryable bool              `json:"retryable"`
		Details   map[string]string `json:"details"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Code != string(CodePreconditionFailed) {
		t.Fatalf("code is %s, want %s", body.Code, CodePreconditionFailed)
	}
	if body.Retryable {
		t.Fatal("a precondition failure was reported as retryable")
	}
	if body.Details["reason_code"] != "PROOF_OF_POSSESSION_INVALID" {
		t.Fatalf("details are %v; the reason code did not survive", body.Details)
	}
}

func TestEveryErrorCarriesTheRequestID(t *testing.T) {
	handler := RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Write(w, r, discard(), Errorf(CodeNotFound, "gone"))
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set(RequestIDHeader, "req_abc-123")
	handler.ServeHTTP(rec, req)

	if got := rec.Header().Get(RequestIDHeader); got != "req_abc-123" {
		t.Fatalf("echoed request id %q, want req_abc-123", got)
	}

	var body struct {
		RequestID string `json:"request_id"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.RequestID != "req_abc-123" {
		t.Fatalf("body carries request id %q, want req_abc-123", body.RequestID)
	}
}

func TestAHostileRequestIDIsReplacedRatherThanEchoed(t *testing.T) {
	// The id reaches logs and response bodies, so a caller must not be able to
	// put newlines, control characters or unbounded text into either.
	for name, hostile := range map[string]string{
		"newline":  "abc\ndef",
		"too long": strings.Repeat("a", 129),
		"spaces":   "a b c",
		"quotes":   `a"b`,
		"empty":    "",
	} {
		t.Run(name, func(t *testing.T) {
			var seen string
			handler := RequestID(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				seen = RequestIDFrom(r.Context())
			}))

			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			req.Header[RequestIDHeader] = []string{hostile}
			handler.ServeHTTP(httptest.NewRecorder(), req)

			if seen == hostile {
				t.Fatalf("a hostile request id was accepted verbatim: %q", hostile)
			}
			if !strings.HasPrefix(seen, "req_") {
				t.Fatalf("replacement id is %q, want a generated req_ id", seen)
			}
		})
	}
}

func TestAnErrorAlreadyInTheHTTPVocabularyPassesThrough(t *testing.T) {
	original := Errorf(CodeAlreadyConsumed, "share code already redeemed")
	if got := FromKernel(original); got != original {
		t.Fatal("FromKernel rewrapped an error that was already an httpapi.Error")
	}
}
