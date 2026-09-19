package testenv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/auth"
)

// Verified onboards a stand-in person for a tenant through the API and the
// orchestrator, to a VERIFIED session with an ACTIVE Identity Block. It is the
// ordinary path a customer takes, so what builds on it — issuance — starts from
// real rows.
func (s *Stack) Verified(t testing.TB, tn Tenant, person string) (sessionID, blockID uuid.UUID) {
	t.Helper()
	return s.onboard(t, tn, person, map[string]any{"subtype": "INITIAL"})
}

// Refreshed runs a CDD refresh of a block for the same stand-in person, to a
// VERIFIED session that appends the block's next version.
func (s *Stack) Refreshed(t testing.TB, tn Tenant, person string, block uuid.UUID) (sessionID uuid.UUID) {
	t.Helper()
	sessionID, _ = s.onboard(t, tn, person, map[string]any{"subtype": "CDD_REFRESH", "block_id": block.String()})
	return sessionID
}

func (s *Stack) onboard(t testing.TB, tn Tenant, person string, create map[string]any) (sessionID, blockID uuid.UUID) {
	t.Helper()
	srv := s.Server(t)
	key := s.Key(t, tn, auth.RoleOnboarding)
	call := func(method, path string, body any, want int) map[string]any {
		t.Helper()
		var reader io.Reader
		if body != nil {
			raw, err := json.Marshal(body)
			must(t, err)
			reader = bytes.NewReader(raw)
		}
		req, err := http.NewRequest(method, srv.URL+path, reader)
		must(t, err)
		req.Header.Set("Authorization", "Bearer "+key)
		if method != http.MethodGet {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", "testenv-"+uuid.NewString())
		}
		res, err := srv.Client().Do(req)
		must(t, err)
		defer func() { _ = res.Body.Close() }()
		raw, _ := io.ReadAll(res.Body)
		if res.StatusCode != want {
			t.Fatalf("%s %s: %d, want %d: %s", method, path, res.StatusCode, want, raw)
		}
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return out
	}
	created := call(http.MethodPost, "/api/v1/verification-sessions", create, http.StatusCreated)
	session := fmt.Sprint(created["session_id"])
	call(http.MethodPost, "/api/v1/verification-sessions/"+session+"/consents", map[string]any{
		"consent_type": "SOURCE_DOCUMENT_FETCH", "text_version": "fetch-v1", "valid_until": "2099-01-01T00:00:00Z",
	}, http.StatusCreated)
	call(http.MethodPost, "/api/v1/verification-sessions/"+session+"/ovd-sources", map[string]any{
		"subject_ref": person, "document_type": "DRIVING_LICENCE",
	}, http.StatusCreated)
	s.Drive(t, tn, uuid.MustParse(session))
	call(http.MethodPost, "/api/v1/verification-sessions/"+session+"/captures", map[string]any{
		"capture_ref": person + ":capture:" + uuid.NewString(),
	}, http.StatusAccepted)
	s.Drive(t, tn, uuid.MustParse(session))
	view := call(http.MethodGet, "/api/v1/verification-sessions/"+session, nil, http.StatusOK)
	if view["state"] != "VERIFIED" {
		t.Fatalf("the session did not verify: %v", view)
	}
	return uuid.MustParse(session), uuid.MustParse(fmt.Sprint(view["block_id"]))
}
