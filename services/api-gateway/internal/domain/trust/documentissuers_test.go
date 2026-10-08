package trust_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/snapshot"
)

// ADR-027: a government key reaches a relier through the registry, signed and
// checkpointed, rather than through a table only we can read — and the trust
// list the intake verifier reads is written in the same unit as the entry.
func TestAGovernmentKeyReachesTheReliersSnapshotThroughTheRegistry(t *testing.T) {
	e := newEnv(t)
	l := e.registry(t)
	g, err := trust.NewGovernance(l)
	must(t, err)
	ctx := context.Background()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	keyID := "gov-" + uuid.NewString()

	req := trust.DocumentIssuerKeyRequest{DocumentIssuerID: "gov-issuer", KeyID: keyID, PublicKey: pub,
		Environment: "dev", State: trust.DocumentIssuerKeyActive, ReasonCode: "ONBOARDED",
		Principal: "prin_gov", CommandID: uuid.NewString()}
	added, err := g.SetDocumentIssuerKey(ctx, req)
	must(t, err)

	// The trust list is the projection, written with the entry.
	var state string
	var seq int64
	must(t, e.pool.QueryRow(ctx, `SELECT state, registered_log_seq FROM document_issuer_keys WHERE key_id = $1`, keyID).
		Scan(&state, &seq))
	if state != "ACTIVE" || seq != added {
		t.Fatalf("trust list row %s at %d, want ACTIVE at %d", state, seq, added)
	}

	// Asking again is the same answer, not a second entry; another public key
	// under the same id is refused.
	if again, err := g.SetDocumentIssuerKey(ctx, req); err != nil || again != 0 {
		t.Fatalf("re-adding the same key: %d, %v", again, err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	clash := req
	clash.PublicKey, clash.CommandID = other, uuid.NewString()
	if _, err := g.SetDocumentIssuerKey(ctx, clash); !fsm.IsCode(err, fsm.CodeConflict) {
		t.Fatalf("a second public key under one id: %v", err)
	}

	withdraw := req
	withdraw.State, withdraw.ReasonCode, withdraw.CommandID = trust.DocumentIssuerKeyRevoked, "KEY_RETIRED", uuid.NewString()
	revoked, err := g.SetDocumentIssuerKey(ctx, withdraw)
	must(t, err)

	cp, _, err := l.IssueCheckpoint(ctx)
	must(t, err)
	entries, err := trust.Entries(ctx, e.pool, l.RegistryID(), 1, cp.TreeSize)
	must(t, err)
	snap, err := trust.SnapshotAt(l.RegistryID(), e.roots, cp, entries, snapshot.Checkpoint{})
	must(t, err)

	k, ok := snap.DocumentIssuerKeyAt(keyID, added)
	if !ok || !ed25519.PublicKey(k.Public).Equal(pub) || k.DocumentIssuerID != "gov-issuer" {
		t.Fatalf("the snapshot does not carry the key at its registration: %+v %v", k, ok)
	}
	if _, ok := snap.DocumentIssuerKeyAt(keyID, added-1); ok {
		t.Fatal("the key is trusted before it was added")
	}
	if _, ok := snap.DocumentIssuerKeyAt(keyID, revoked); ok {
		t.Fatal("the key is still trusted once withdrawn")
	}
}
