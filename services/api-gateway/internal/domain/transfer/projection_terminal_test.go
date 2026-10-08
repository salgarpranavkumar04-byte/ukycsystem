package transfer_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/transfer"
)

// §15.6, over every terminal a transfer can reach: what the relier is told,
// and — before holder verification — what it is not. A relier must never be
// able to tell a revoked credential from a holder who walked away, because a
// transfer it can start would then answer questions about credentials.
func TestTheRelierSeesTheSameThingForEveryPreVerificationEnding(t *testing.T) {
	type ending struct {
		state  transfer.State
		reason string
	}
	// Each of these is reached by its own path elsewhere in these tests; here
	// the question is only what the relier is shown for each.
	for _, e := range []ending{
		{transfer.StateConsentDenied, transfer.ReasonConsentDenied},
		{transfer.StateCancelled, transfer.ReasonCancelled},
		{transfer.StateExpired, transfer.ReasonExpired},
		{transfer.StateCredentialSignatureInvalid, "SIGNATURE_INVALID"},
		{transfer.StateCredentialRevoked, transfer.ReasonRevoked},
		{transfer.StateCredentialExpired, transfer.ReasonExpiredCredential},
		{transfer.StateCredentialInvalid, transfer.ReasonSuspended},
		{transfer.StateInconclusive, transfer.ReasonTrustDataStale},
	} {
		status, coarse := transfer.RelierStatusFor(e.state, false, false)
		if status != transfer.RelierNotCompleted || coarse != transfer.CoarseHolderIncomplete {
			t.Errorf("%s shows the relier %s / %s", e.state, status, coarse)
		}
	}
	// Holder verification's own failures are the relier's business: they are
	// about its channel, and say nothing about the credential.
	for _, state := range []transfer.State{transfer.StateLivenessFailed, transfer.StateHolderMismatch} {
		status, coarse := transfer.RelierStatusFor(state, false, true)
		if status != transfer.RelierNotCompleted || coarse != transfer.CoarseVerificationFailed {
			t.Errorf("%s shows the relier %s / %s", state, status, coarse)
		}
	}
	// INCONCLUSIVE is read by where it happened: at the credential, it is the
	// coarse answer; at holder verification, it is the channel's.
	if _, coarse := transfer.RelierStatusFor(transfer.StateInconclusive, false, true); coarse != transfer.CoarseVerificationFailed {
		t.Errorf("an inconclusive holder check shows %s", coarse)
	}
	// After verification there is nothing left to hide: the relier is told
	// exactly where its transfer ended.
	for _, state := range []transfer.State{transfer.StateConsentRevoked, transfer.StateAuthorizationRevoked,
		transfer.StateDeliveryExpired, transfer.StateCancelled, transfer.StateExpired} {
		status, _ := transfer.RelierStatusFor(state, true, true)
		if status != string(state) {
			t.Errorf("after verification %s shows the relier %s", state, status)
		}
	}
}

// The issuer learns nothing of where its credential went. Across the whole
// path — request, selection, consent, verification, authorization, delivery —
// the issuer's own tenant holds its share code and its credential's own
// records, and nothing naming the relier, the transfer or the holder session.
func TestTheIssuerLearnsNothingOfWhereItsCredentialWent(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	person := "blind-" + uuid.NewString()[:8]
	transferID := w.available(t, person)
	sess := w.holderOf(t, transferID)
	_, err := w.retrieve(t, transferID)
	must(t, err)

	leaks := []string{transferID.String(), w.relier.InstitutionID.String(), w.relier.ID.String(), sess.String()}
	for _, q := range []struct {
		what  string
		query string
	}{
		{"domain events", `SELECT coalesce(payload::text, '') || aggregate_id::text FROM domain_events WHERE tenant_id = $1`},
		{"audit records", `SELECT a::text FROM audit_records a WHERE tenant_id = $1`},
		{"evidence", `SELECT e::text FROM evidence e WHERE tenant_id = $1`},
		{"consents", `SELECT c::text FROM consents c WHERE tenant_id = $1`},
		{"credentials", `SELECT c::text FROM credentials c WHERE tenant_id = $1`},
		{"deliveries", `SELECT d::text FROM delivered_claims d WHERE tenant_id = $1`},
	} {
		rows, err := w.s.Pool.Query(ctx, q.query, w.issuer.ID)
		must(t, err)
		for rows.Next() {
			var text string
			must(t, rows.Scan(&text))
			for _, leak := range leaks {
				if strings.Contains(text, leak) {
					t.Errorf("the issuer's %s name %s", q.what, leak)
				}
			}
		}
		rows.Close()
		must(t, rows.Err())
	}
}

// holderOf is the holder session a transfer was carried by.
func (w world) holderOf(t *testing.T, transferID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	must(t, w.s.Pool.QueryRow(context.Background(), `
		SELECT holder_session_id FROM credential_transfer_sessions WHERE transfer_session_id = $1`,
		transferID).Scan(&id))
	return id
}
