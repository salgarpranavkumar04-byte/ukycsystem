package institutionnode

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/institution"
)

// CoreCommonName is the client certificate the data plane accepts: uKYC's
// core. Nothing else may store, read or release an institution's objects.
const CoreCommonName = "ukyc-core"

// grantLifetime bounds a capture read grant.
const grantLifetime = time.Minute

// DataHandler is the mTLS data plane uKYC's core calls:
//
//	PUT  /v1/objects/{kind}/{id}        store an object the institution now holds
//	GET  /v1/objects/{kind}/{id}        read it back, briefly, under the institution's authority
//	POST /v1/release                    release a credential under uKYC's authorization
//	POST /v1/captures/{ref}/grants      a single-use, one-minute read grant for a capture
//	GET  /v1/captures/grants/{token}    the capture, once
func (n *Node) DataHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /v1/objects/{kind}/{id}", n.putObject)
	mux.HandleFunc("GET /v1/objects/{kind}/{id}", n.getObject)
	mux.HandleFunc("POST /v1/release", n.release)
	mux.HandleFunc("POST /v1/captures/{ref}/grants", n.grantCapture)
	mux.HandleFunc("GET /v1/captures/grants/{token}", n.fetchCapture)
	mux.HandleFunc("GET /healthz", n.health)
	return requireCore(mux)
}

// requireCore admits only uKYC's core certificate. TLS has already checked the
// chain; this checks who it is.
func requireCore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != CoreCommonName {
			http.Error(w, "a uKYC core client certificate is required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (n *Node) putObject(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		http.Error(w, "unreadable body", http.StatusBadRequest)
		return
	}
	if err := n.Put(r.Context(), institution.Kind(r.PathValue("kind")), r.PathValue("id"), body); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (n *Node) getObject(w http.ResponseWriter, r *http.Request) {
	v, err := n.Get(r.Context(), institution.Kind(r.PathValue("kind")), r.PathValue("id"))
	if errors.Is(err, institution.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write(v)
}

func (n *Node) release(w http.ResponseWriter, r *http.Request) {
	var sa institution.SignedAuthorization
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&sa); err != nil {
		http.Error(w, "unreadable authorization", http.StatusBadRequest)
		return
	}
	k, err := n.AuthorizationKey()
	if err != nil {
		http.Error(w, "this node has no uKYC key configured", http.StatusServiceUnavailable)
		return
	}
	pkg, err := institution.ReleaseFrom(r.Context(), n, k, sa, time.Now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	writeJSON(w, http.StatusOK, pkg)
}

func (n *Node) grantCapture(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("ref")
	var exists bool
	if err := n.db.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM inst_captures WHERE capture_ref = $1)`, ref).
		Scan(&exists); err != nil || !exists {
		http.NotFound(w, r)
		return
	}
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)
	d := sha256.Sum256([]byte(token))
	if _, err := n.db.Exec(r.Context(), `INSERT INTO inst_capture_grants (token_digest, capture_ref, expires_at)
		VALUES ($1, $2, now() + make_interval(secs => $3))`, d[:], ref, grantLifetime.Seconds()); err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"token": token})
}

func (n *Node) fetchCapture(w http.ResponseWriter, r *http.Request) {
	d := sha256.Sum256([]byte(r.PathValue("token")))
	var ref string
	// Single use: the grant is spent in the same statement that reads it.
	err := n.db.QueryRow(r.Context(), `
		UPDATE inst_capture_grants SET used_at = now()
		 WHERE token_digest = $1 AND used_at IS NULL AND expires_at > now()
		RETURNING capture_ref`, d[:]).Scan(&ref)
	if err != nil {
		http.Error(w, "no such grant", http.StatusForbidden)
		return
	}
	media, err := n.readCapture(ref)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write(media)
}

func (n *Node) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := n.db.Ping(ctx); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	if n.cache != nil {
		if err := n.cache.Ping(ctx).Err(); err != nil {
			http.Error(w, "cache unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "node_id": n.cfg.NodeID})
}

// StoreCapture keeps a short video in the node's own storage, encrypted under
// the node's key, and returns its SHA-256.
func (n *Node) StoreCapture(ctx context.Context, ref string, media []byte) ([]byte, error) {
	if !objectIDPattern.MatchString(ref) || len(media) == 0 {
		return nil, errors.New("institutionnode: a capture has a reference and content")
	}
	ct, err := n.seal(institution.KindCapture, ref, media)
	if err != nil {
		return nil, err
	}
	path := n.capturePath(ref)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, ct, 0o600); err != nil {
		return nil, err
	}
	d := sha256.Sum256(media)
	if _, err := n.db.Exec(ctx, `INSERT INTO inst_captures (capture_ref, capture_digest, storage_path) VALUES ($1,$2,$3)
		ON CONFLICT (capture_ref) DO NOTHING`, ref, d[:], path); err != nil {
		return nil, err
	}
	return d[:], nil
}

func (n *Node) readCapture(ref string) ([]byte, error) {
	ct, err := os.ReadFile(n.capturePath(ref))
	if err != nil {
		return nil, err
	}
	return n.open(institution.KindCapture, ref, ct)
}

// AppHandler is the institution's own app API — what its customer app and
// admin backend call. Authenticated by the institution's app token; never by
// uKYC.
//
//	GET  /app/v1/config
//	GET  /app/v1/customers?customer_ref=…          lookup: found or not
//	POST /app/v1/customers                         create the institution's own customer
//	POST /app/v1/customers/{id}/accounts           open an account
//	POST /app/v1/captures                          record a short video in the node's storage
//	POST /app/v1/kyc-records                       record an initial KYC or accepted reuse
func (n *Node) AppHandler() (http.Handler, error) {
	token, err := readSecret(n.cfg.AppTokenFile)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /app/v1/config", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"institution_id": n.cfg.InstitutionID.String(), "node_id": n.cfg.NodeID})
	})
	mux.HandleFunc("GET /app/v1/customers", n.lookupCustomer)
	mux.HandleFunc("POST /app/v1/customers", n.createCustomer)
	mux.HandleFunc("POST /app/v1/customers/{id}/accounts", n.createAccount)
	mux.HandleFunc("POST /app/v1/captures", n.recordCapture)
	mux.HandleFunc("POST /app/v1/kyc-records", n.recordKYC)
	mux.HandleFunc("GET /healthz", n.health)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if r.URL.Path != "/healthz" && subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			http.Error(w, "the institution's app token is required", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	}), nil
}

// Customer is an institution's own customer.
type Customer struct {
	CustomerID          uuid.UUID `json:"customer_id"`
	CustomerRef         string    `json:"customer_ref"`
	UKYCBlockID         *string   `json:"ukyc_block_id,omitempty"`
	UKYCRelationshipRef *string   `json:"ukyc_relationship_ref,omitempty"`
	Status              string    `json:"status"`
}

func (n *Node) lookupCustomer(w http.ResponseWriter, r *http.Request) {
	ref := r.URL.Query().Get("customer_ref")
	var c Customer
	err := n.db.QueryRow(r.Context(), `SELECT customer_id, customer_ref, ukyc_block_id::text, ukyc_relationship_ref, status
		FROM inst_customers WHERE customer_ref = $1`, ref).Scan(&c.CustomerID, &c.CustomerRef, &c.UKYCBlockID,
		&c.UKYCRelationshipRef, &c.Status)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusOK, map[string]any{"found": false})
		return
	}
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"found": true, "customer": c})
}

func (n *Node) createCustomer(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CustomerRef         string  `json:"customer_ref"`
		UKYCBlockID         *string `json:"ukyc_block_id"`
		UKYCRelationshipRef *string `json:"ukyc_relationship_ref"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil || in.CustomerRef == "" {
		http.Error(w, "customer_ref is required", http.StatusBadRequest)
		return
	}
	id := uuid.Must(uuid.NewV7())
	if _, err := n.db.Exec(r.Context(), `INSERT INTO inst_customers (customer_id, customer_ref, ukyc_block_id, ukyc_relationship_ref)
		VALUES ($1, $2, $3::uuid, $4)`, id, in.CustomerRef, in.UKYCBlockID, in.UKYCRelationshipRef); err != nil {
		http.Error(w, "the customer already exists", http.StatusConflict)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"customer_id": id.String()})
}

func (n *Node) createAccount(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Product string `json:"product"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil || in.Product == "" {
		http.Error(w, "product is required", http.StatusBadRequest)
		return
	}
	id := uuid.Must(uuid.NewV7())
	if _, err := n.db.Exec(r.Context(), `INSERT INTO inst_accounts (account_id, customer_id, product) VALUES ($1, $2::uuid, $3)`,
		id, r.PathValue("id"), in.Product); err != nil {
		http.Error(w, "no such customer", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"account_id": id.String()})
}

func (n *Node) recordCapture(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CaptureRef string `json:"capture_ref"`
		Media      string `json:"media"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<20)).Decode(&in); err != nil {
		http.Error(w, "capture_ref and media are required", http.StatusBadRequest)
		return
	}
	media, err := base64.StdEncoding.DecodeString(in.Media)
	if err != nil {
		http.Error(w, "media is base64", http.StatusBadRequest)
		return
	}
	d, err := n.StoreCapture(r.Context(), in.CaptureRef, media)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"capture_ref": in.CaptureRef,
		"capture_digest": base64.RawURLEncoding.EncodeToString(d)})
}

func (n *Node) recordKYC(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CustomerID     *string         `json:"customer_id"`
		Kind           string          `json:"kind"`
		UKYCSessionID  *string         `json:"ukyc_session_id"`
		UKYCBlockID    *string         `json:"ukyc_block_id"`
		CredentialID   *string         `json:"credential_id"`
		ReuseRequestID *string         `json:"reuse_request_id"`
		Result         string          `json:"result"`
		Detail         json.RawMessage `json:"detail"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&in); err != nil {
		http.Error(w, "unreadable record", http.StatusBadRequest)
		return
	}
	id := uuid.Must(uuid.NewV7())
	var detail []byte
	if len(in.Detail) > 0 {
		var err error
		if detail, err = n.seal("kyc_record", id.String(), in.Detail); err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	if _, err := n.db.Exec(r.Context(), `INSERT INTO inst_kyc_records (kyc_record_id, customer_id, kind, ukyc_session_id,
		ukyc_block_id, credential_id, reuse_request_id, result, detail_ct)
		VALUES ($1, $2::uuid, $3, $4::uuid, $5::uuid, $6::uuid, $7::uuid, $8, $9)`, id, in.CustomerID, in.Kind, in.UKYCSessionID,
		in.UKYCBlockID, in.CredentialID, in.ReuseRequestID, in.Result, detail); err != nil {
		http.Error(w, fmt.Sprintf("record refused: %v", err), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"kyc_record_id": id.String()})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
