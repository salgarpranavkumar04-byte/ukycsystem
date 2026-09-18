package agent

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// MaxLogPage bounds one page of the signing-log export.
const MaxLogPage = 1000

// Handler serves the agent's API: POST /v1/sign, GET /v1/keys,
// GET /v1/signing-log, GET /healthz. Refusals answer with the reason code only;
// payloads are never logged.
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sign", a.handleSign)
	// The signing log, for reconciliation against the registry (§20.3,
	// T-SIG-15). It holds digests, never objects, and every line carries the
	// hash chaining it to the one before, so a reader verifies it whole.
	mux.HandleFunc("GET /v1/signing-log", func(w http.ResponseWriter, r *http.Request) {
		after, err1 := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		limit, err2 := strconv.Atoi(r.URL.Query().Get("limit"))
		if r.URL.Query().Get("after") == "" {
			after, err1 = 0, nil
		}
		if r.URL.Query().Get("limit") == "" {
			limit, err2 = MaxLogPage, nil
		}
		if err1 != nil || err2 != nil || after < 0 || limit < 1 || limit > MaxLogPage {
			writeJSON(w, http.StatusBadRequest, map[string]string{"code": ReasonMalformed})
			return
		}
		records, err := a.log.Records(after, limit)
		if err != nil {
			a.cfg.Logger.Error("the signing log could not be read", "error_class", "SIGNING_LOG")
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"code": ReasonSigningLogError})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"records": records})
	})
	mux.HandleFunc("GET /v1/keys", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"mode": a.cfg.Mode, "keys": a.PublicKeys()})
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	return mux
}

func (a *Agent) handleSign(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 2*maxObjectBytes))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": ReasonMalformed})
		return
	}
	var req SignRequest
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": ReasonMalformed})
		return
	}
	resp, err := a.Sign(req)
	var refusal *Refusal
	switch {
	case errors.As(err, &refusal):
		a.cfg.Logger.Warn("signature refused", "reason", refusal.Reason, "requested_by", req.Authorization.RequestedBy,
			"job_id", req.Authorization.JobID)
		status := http.StatusUnprocessableEntity
		switch refusal.Reason {
		case ReasonRateLimited:
			status = http.StatusTooManyRequests
		case ReasonUnauthorized:
			status = http.StatusForbidden
		case ReasonSigningLogError:
			status = http.StatusServiceUnavailable
		}
		writeJSON(w, status, map[string]string{"code": refusal.Reason})
	case err != nil:
		a.cfg.Logger.Error("signing failed", "error_class", "INTERNAL")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"code": "INTERNAL"})
	default:
		writeJSON(w, http.StatusOK, resp)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ServerTLS is the agent's mTLS configuration: its own certificate, and only
// clients whose certificate the given CA issued.
func ServerTLS(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("agent: load server certificate: %w", err)
	}
	pool, err := loadPool(clientCAFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
	}, nil
}

// ClientTLS is the core's mTLS configuration for talking to an agent: its
// client certificate, and only an agent certificate the CA issued for
// serverName.
func ClientTLS(caFile, certFile, keyFile, serverName string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("agent: load client certificate: %w", err)
	}
	pool, err := loadPool(caFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, RootCAs: pool, ServerName: serverName}, nil
}

func loadPool(caFile string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(caFile) //nolint:gosec // an operator-configured CA file
	if err != nil {
		return nil, fmt.Errorf("agent: read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("agent: the CA file holds no certificate")
	}
	return pool, nil
}
