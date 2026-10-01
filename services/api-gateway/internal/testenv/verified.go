package testenv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/domain/biometricref"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// Verified onboards a stand-in person for a tenant through the API and the
// orchestrator, to a VERIFIED session with an ACTIVE Identity Block. It is the
// ordinary path a customer takes, so what builds on it — issuance — starts from
// real rows.
func (s *Stack) Verified(t testing.TB, tn Tenant, person string) (sessionID, blockID uuid.UUID) {
	t.Helper()
	return s.onboard(t, tn, person, map[string]any{"subtype": "INITIAL"}, false)
}

// Enrolled onboards like Verified, with the holder's consent to biometric
// reuse enrollment: the block's holder reference is enrolled from the capture,
// so its credentials are bound to the holder and can be presented.
func (s *Stack) Enrolled(t testing.TB, tn Tenant, person string) (sessionID, blockID uuid.UUID) {
	t.Helper()
	return s.onboard(t, tn, person, map[string]any{"subtype": "INITIAL"}, true)
}

// TryEnrolled runs an enrolled onboarding as far as it goes, and returns the
// error driving it met, if any, rather than failing.
func (s *Stack) TryEnrolled(t testing.TB, tn Tenant, person string) (sessionID uuid.UUID, err error) {
	t.Helper()
	return s.onboarding(t, tn, person, map[string]any{"subtype": "INITIAL"}, true)
}

// Refreshed runs a CDD refresh of a block for the same stand-in person, to a
// VERIFIED session that appends the block's next version.
func (s *Stack) Refreshed(t testing.TB, tn Tenant, person string, block uuid.UUID) (sessionID uuid.UUID) {
	t.Helper()
	sessionID, _ = s.onboard(t, tn, person, map[string]any{"subtype": "CDD_REFRESH", "block_id": block.String()}, false)
	return sessionID
}

func (s *Stack) onboard(t testing.TB, tn Tenant, person string, create map[string]any, enroll bool) (sessionID, blockID uuid.UUID) {
	t.Helper()
	session, err := s.onboarding(t, tn, person, create, enroll)
	must(t, err)
	var state string
	must(t, s.Pool.QueryRow(context.Background(), `SELECT state, block_id FROM verification_sessions WHERE session_id = $1`, session).
		Scan(&state, &blockID))
	if state != "VERIFIED" {
		t.Fatalf("the session did not verify: %s", state)
	}
	return session, blockID
}

func (s *Stack) onboarding(t testing.TB, tn Tenant, person string, create map[string]any, enroll bool) (uuid.UUID, error) {
	t.Helper()
	call := s.caller(t, tn)
	created := call(http.MethodPost, "/api/v1/verification-sessions", create, http.StatusCreated)
	session := fmt.Sprint(created["session_id"])
	return s.runSession(t, tn, person, uuid.MustParse(session), enroll, call)
}

// RunSession drives a session someone else opened — a change's own CDD refresh
// — through the customer's part of it: the consents, the document, the capture
// and the decision. The options vary the document it is run with, which is how
// a test makes a refresh find something different from last time.
func (s *Stack) RunSession(t testing.TB, tn Tenant, person string, sessionID uuid.UUID, with ...Document) error {
	t.Helper()
	_, err := s.runSession(t, tn, person, sessionID, false, s.caller(t, tn), with...)
	return err
}

// Document varies the documents a session is run with.
type Document func(*documents)

// documents is what a session will be given. A session fetches one document:
// its SOURCE_DOCUMENT_FETCH consent is unique per session, and one consent
// permits one fetch.
type documents struct {
	primary map[string]any
}

// OfType runs the session with a document of this type. A refresh that pulls a
// different kind of document has changed the customer's primary identity
// document, which is a material change.
func OfType(documentType string) Document {
	return func(d *documents) { d.primary["document_type"] = documentType }
}

// AsPerson runs the session with a document about this subject, so a refresh
// finds a different person behind the same block: the subject itself changed,
// which is as material as a change gets.
func AsPerson(subject string) Document {
	return func(d *documents) { d.primary["subject_ref"] = subject }
}

func (s *Stack) runSession(t testing.TB, tn Tenant, person string, sessionID uuid.UUID, enroll bool,
	call func(method, path string, body any, want int) map[string]any, with ...Document) (uuid.UUID, error) {
	t.Helper()
	session := sessionID.String()
	call(http.MethodPost, "/api/v1/verification-sessions/"+session+"/consents", map[string]any{
		"consent_type": "SOURCE_DOCUMENT_FETCH", "text_version": "fetch-v1", "valid_until": "2099-01-01T00:00:00Z",
	}, http.StatusCreated)
	if enroll {
		call(http.MethodPost, "/api/v1/verification-sessions/"+session+"/consents", map[string]any{
			"consent_type": "BIOMETRIC_REUSE_ENROLLMENT", "text_version": "enrollment-v1", "valid_until": "2099-01-01T00:00:00Z",
		}, http.StatusCreated)
	}
	docs := documents{primary: map[string]any{"subject_ref": person, "document_type": "DRIVING_LICENCE"}}
	for _, opt := range with {
		opt(&docs)
	}
	call(http.MethodPost, "/api/v1/verification-sessions/"+session+"/ovd-sources", docs.primary, http.StatusCreated)
	s.Drive(t, tn, sessionID)
	call(http.MethodPost, "/api/v1/verification-sessions/"+session+"/captures", map[string]any{
		"capture_ref": person + ":capture:" + uuid.NewString(),
	}, http.StatusAccepted)
	_, err := s.DriveErr(t, tn, sessionID)
	return sessionID, err
}

// caller is the tenant's own onboarding client, as the helpers above use it.
func (s *Stack) caller(t testing.TB, tn Tenant) func(method, path string, body any, want int) map[string]any {
	t.Helper()
	srv := s.Server(t)
	key := s.Key(t, tn, auth.RoleOnboarding)
	return func(method, path string, body any, want int) map[string]any {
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
}

// Templates is the stack's template extractor: a template that names the
// person behind a capture ("person:capture:<id>"). A person named
// "lowquality-…" yields a template below the enrollment minimum, one named
// "notemplate-…" yields none, and one named "extractor-down-…" finds the
// extractor unreachable.
type Templates struct{}

// TemplateFormat is the stack's template format.
const TemplateFormat = "testenv-template-v1"

// Extract implements biometricref.TemplateExtractor.
func (Templates) Extract(_ context.Context, subject string) (biometricref.Template, error) {
	person, _, ok := strings.Cut(subject, ":capture:")
	if !ok || person == "" || strings.HasPrefix(person, "notemplate-") {
		return biometricref.Template{}, biometricref.ErrNoTemplate
	}
	if strings.HasPrefix(person, "extractor-down-") {
		return biometricref.Template{}, errors.New("testenv: the template extractor is not answering")
	}
	quality := 900_000
	if strings.HasPrefix(person, "lowquality-") {
		quality = 100_000
	}
	return biometricref.Template{Bytes: []byte(TemplateFormat + ":" + person), Format: TemplateFormat, QualityPPM: quality,
		ModelID: "testenv-extractor", ModelVersion: "1", ProviderClass: verification.ClassStandIn}, nil
}
