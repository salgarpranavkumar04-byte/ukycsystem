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
	"strings"
)

// Handler serves the agent's API: POST /v1/sign, GET /v1/keys, GET /healthz.
// Refusals answer with the reason code only; payloads are never logged.
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sign", a.handleSign)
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
