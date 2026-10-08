package service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/testenv"
)

// The timer ends what ran out of time: an open transfer past its expiry (and
// its request code with it), and an unused share code. A sweep scoped to other
// tenants — a transfer is scoped by its relier — moves nothing.
func TestTheTransferSweepsEndWhatRanOut(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	agents := s.Issuing(t)
	bank := s.IssuingTenant(t, false)
	agents.Add(t, bank.InstitutionID, "dev", bank.CredentialKey, bank.StatusKey)
	relier := s.RelyingTenant(t)
	svc, err := transfer.NewService(s.App, s.Pool, s.Digests, s.Platform, "svc_transfer",
		transfer.Options{Env: "dev", TransferTTL: time.Second, ShareCodeTTL: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	r, err := svc.Request(ctx, transfer.RequestInput{TenantID: relier.ID, InstitutionID: relier.InstitutionID, Purpose: "ACCOUNT_OPENING",
		Claims: []string{"legal_name"}, MinAssurance: "AL1", RPNonce: base64.RawURLEncoding.EncodeToString(nonce),
		Principal: "prin_relier", CommandID: uuid.NewString()})
	if err != nil {
		t.Fatal(err)
	}
	cred, _ := s.IssuedBound(t, bank, "swept-"+uuid.NewString()[:8])
	code, err := svc.IssueShareCode(ctx, transfer.ShareCodeInput{TenantID: bank.ID, InstitutionID: bank.InstitutionID,
		CredentialID: cred, Principal: "prin_issuer", CommandID: uuid.NewString()})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)

	elsewhere := sweeps{pool: s.Pool, tenants: []uuid.UUID{uuid.New()}, transfers: svc}
	if n, err := elsewhere.expireTransfers(ctx); err != nil || n != 0 {
		t.Fatalf("a sweep for other tenants ended %d transfers: %v", n, err)
	}
	mine := sweeps{pool: s.Pool, tenants: []uuid.UUID{relier.ID, bank.ID}, transfers: svc}
	if n, err := mine.expireTransfers(ctx); err != nil || n != 1 {
		t.Fatalf("ended %d transfers: %v", n, err)
	}
	if n, err := mine.expireCodes(ctx); err != nil || n != 1 {
		t.Fatalf("ended %d codes: %v", n, err)
	}
	var transferState, requestCode, shareCode string
	if err := s.Pool.QueryRow(ctx, `
		SELECT t.state, r.state, (SELECT state FROM share_codes WHERE code_id = $2)
		  FROM credential_transfer_sessions t JOIN request_codes r ON r.transfer_session_id = t.transfer_session_id
		 WHERE t.transfer_session_id = $1`, r.TransferID, code.CodeID).Scan(&transferState, &requestCode, &shareCode); err != nil {
		t.Fatal(err)
	}
	if transferState != "EXPIRED" || requestCode != "EXPIRED" || shareCode != "EXPIRED" {
		t.Fatalf("after the sweeps: transfer %s, request code %s, share code %s", transferState, requestCode, shareCode)
	}
}
