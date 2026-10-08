package keyprovider_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
)

// A key rewrapped into the new epoch still opens once the old epoch is
// retired; a key left behind in the old epoch — a destroyed key's surviving
// copy — no longer does. That is R-18's whole claim.
func TestRetiringAnEpochShredsWhatWasNotCarriedForward(t *testing.T) {
	p, _, _ := newProvider(t)
	ctx := context.Background()
	key := bytes.Repeat([]byte{7}, 32)

	live, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_live", key)
	if err != nil {
		t.Fatal(err)
	}
	purged, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_purged", key)
	if err != nil {
		t.Fatal(err)
	}

	next, err := p.RotateKEK(ctx, institution, keyprovider.PurposePII)
	if err != nil || next != 2 {
		t.Fatalf("RotateKEK = %d, %v; want 2", next, err)
	}
	live, err = p.RewrapDEK(ctx, live)
	if err != nil || live.KEKVersion != 2 {
		t.Fatalf("RewrapDEK = v%d, %v; want v2", live.KEKVersion, err)
	}

	if err := p.RetireKEKVersionsBelow(ctx, institution, keyprovider.PurposePII, 3); !errors.Is(err, keyprovider.ErrRetireCurrent) {
		t.Fatalf("retiring the current version: %v, want ErrRetireCurrent", err)
	}
	if err := p.RetireKEKVersionsBelow(ctx, institution, keyprovider.PurposePII, 2); err != nil {
		t.Fatalf("RetireKEKVersionsBelow: %v", err)
	}

	use := authz(keyprovider.UseCDDReview, keyprovider.KindInstitution)
	if got, err := p.UnwrapDEK(ctx, live, use); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("the carried-forward key no longer opens: %v", err)
	}
	if _, err := p.UnwrapDEK(ctx, purged, use); err == nil {
		t.Fatal("a key left in the retired epoch still opens")
	}
}

// The same claim against OpenBao: raising the minimum decryption version and
// trimming leaves the carried-forward key opening and the left-behind one not.
func TestTransitRetiringAnEpochShredsWhatWasNotCarriedForward(t *testing.T) {
	ctx := context.Background()
	p := transit(t, &recorder{})
	// Retirement cannot be undone, so each run gets a key of its own.
	owner := fmt.Sprintf("instepoch%d", time.Now().UnixNano())
	if _, err := p.EnsureKEK(ctx, owner, keyprovider.PurposePII); err != nil {
		t.Fatalf("EnsureKEK: %v", err)
	}
	key := dek(t)
	live, err := p.WrapDEK(ctx, owner, keyprovider.PurposePII, "dek-live", key)
	if err != nil {
		t.Fatal(err)
	}
	purged, err := p.WrapDEK(ctx, owner, keyprovider.PurposePII, "dek-purged", key)
	if err != nil {
		t.Fatal(err)
	}
	next, err := p.RotateKEK(ctx, owner, keyprovider.PurposePII)
	if err != nil {
		t.Fatal(err)
	}
	if live, err = p.RewrapDEK(ctx, live); err != nil || live.KEKVersion != next {
		t.Fatalf("RewrapDEK = v%d, %v; want v%d", live.KEKVersion, err, next)
	}
	if err := p.RetireKEKVersionsBelow(ctx, owner, keyprovider.PurposePII, next); err != nil {
		t.Fatalf("RetireKEKVersionsBelow: %v", err)
	}
	if got, err := p.UnwrapDEK(ctx, live, serviceAuthz(owner)); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("the carried-forward key no longer opens: %v", err)
	}
	if _, err := p.UnwrapDEK(ctx, purged, serviceAuthz(owner)); err == nil {
		t.Fatal("a key left in the retired epoch still opens")
	}
}
