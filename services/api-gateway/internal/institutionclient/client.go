// Package institutionclient is uKYC's core reaching institution nodes (Phase
// 2B): an institution.Store over mTLS that finds each institution's node in
// institution_runtimes. The core holds a client certificate and nothing else —
// no institution's database credentials, no institution's key.
package institutionclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/institution"
	"ukyc/services/api-gateway/internal/provision"
)

// DB reads institution_runtimes.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Store reaches institutions' nodes.
type Store struct {
	db     DB
	client *http.Client
}

var _ institution.Store = (*Store)(nil)

// New builds the store with uKYC's core certificate from pkiDir.
func New(db DB, pkiDir string) (*Store, error) {
	c, err := provision.CoreClient(pkiDir)
	if err != nil {
		return nil, fmt.Errorf("institutionclient: the core's client certificate: %w", err)
	}
	return &Store{db: db, client: c}, nil
}

// endpoint is an institution's node, if it is up.
func (s *Store) endpoint(ctx context.Context, institutionID uuid.UUID) (string, error) {
	var endpoint *string
	var state string
	err := s.db.QueryRow(ctx, `SELECT node_endpoint, state FROM institution_runtimes WHERE institution_id = $1`,
		institutionID).Scan(&endpoint, &state)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (endpoint == nil || !provision.Ready(state))) {
		return "", fmt.Errorf("%w: %s has no ready node", institution.ErrUnavailable, institutionID)
	}
	if err != nil {
		return "", err
	}
	return *endpoint, nil
}

func (s *Store) call(ctx context.Context, institutionID uuid.UUID, method, path string, body []byte) ([]byte, int, error) {
	base, err := s.endpoint(ctx, institutionID)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	res, err := s.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", institution.ErrUnavailable, err)
	}
	defer func() { _ = res.Body.Close() }()
	out, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", institution.ErrUnavailable, err)
	}
	return out, res.StatusCode, nil
}

func objectPath(kind institution.Kind, id string) string {
	return "/v1/objects/" + url.PathEscape(string(kind)) + "/" + url.PathEscape(id)
}

// Put implements institution.Store.
func (s *Store) Put(ctx context.Context, institutionID uuid.UUID, kind institution.Kind, id string, value []byte) error {
	out, status, err := s.call(ctx, institutionID, http.MethodPut, objectPath(kind, id), value)
	if err != nil {
		return err
	}
	if status != http.StatusNoContent {
		return fmt.Errorf("institutionclient: the node refused %s %s: %d %s", kind, id, status, bytes.TrimSpace(out))
	}
	return nil
}

// Get implements institution.Store.
func (s *Store) Get(ctx context.Context, institutionID uuid.UUID, kind institution.Kind, id string) ([]byte, error) {
	out, status, err := s.call(ctx, institutionID, http.MethodGet, objectPath(kind, id), nil)
	switch {
	case err != nil:
		return nil, err
	case status == http.StatusNotFound:
		return nil, institution.ErrNotFound
	case status != http.StatusOK:
		return nil, fmt.Errorf("%w: %d", institution.ErrUnavailable, status)
	}
	return out, nil
}

// Release implements institution.Store.
func (s *Store) Release(ctx context.Context, institutionID uuid.UUID, sa institution.SignedAuthorization) (hpke.Package, error) {
	body, err := json.Marshal(sa)
	if err != nil {
		return hpke.Package{}, err
	}
	out, status, err := s.call(ctx, institutionID, http.MethodPost, "/v1/release", body)
	if err != nil {
		return hpke.Package{}, err
	}
	if status != http.StatusOK {
		return hpke.Package{}, fmt.Errorf("institutionclient: the institution refused the release: %d %s", status, bytes.TrimSpace(out))
	}
	var pkg hpke.Package
	if err := json.Unmarshal(out, &pkg); err != nil {
		return hpke.Package{}, err
	}
	return pkg, nil
}

// FetchCapture implements institution.Store: a single-use grant from the
// institution, then the capture, once.
func (s *Store) FetchCapture(ctx context.Context, institutionID uuid.UUID, captureRef string) ([]byte, error) {
	out, status, err := s.call(ctx, institutionID, http.MethodPost, "/v1/captures/"+url.PathEscape(captureRef)+"/grants", nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, institution.ErrNotFound
	}
	var g struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(out, &g); err != nil {
		return nil, err
	}
	media, status, err := s.call(ctx, institutionID, http.MethodGet, "/v1/captures/grants/"+url.PathEscape(g.Token), nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("institutionclient: the capture grant was refused: %d", status)
	}
	return media, nil
}
