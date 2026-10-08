package keyprovider_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
)

// P2.1: the transit provider, against a real OpenBao.
//
// These tests skip unless BAO_ADDR and BAO_TOKEN are set, the way the
// database-backed tests skip without APP_DSN. `scripts/bao-dev.sh` starts a
// development server and prints the two variables.

func transit(t *testing.T, sink keyprovider.AuditSink) *keyprovider.TransitProvider {
	t.Helper()
	addr, token := os.Getenv("BAO_ADDR"), os.Getenv("BAO_TOKEN")
	if addr == "" || token == "" {
		t.Skip("Skipping transit test: set BAO_ADDR and BAO_TOKEN (scripts/bao-dev.sh)")
	}
	p, err := keyprovider.NewTransit(keyprovider.TransitConfig{
		Address: addr, Token: token, Env: "dev", Prefix: "ukyctest", Audit: sink,
	})
	if err != nil {
		t.Fatalf("NewTransit: %v", err)
	}
	return p
}

// The key is never released: a data key is wrapped and unwrapped by OpenBao,
// and what this process holds in between is a ciphertext.
func TestTransitWrapsAndUnwrapsWithoutHoldingTheKey(t *testing.T) {
	ctx := context.Background()
	sink := &recorder{}
	p := transit(t, sink)
	owner := "inst" + strings.ReplaceAll(t.Name(), "/", "")

	if _, err := p.EnsureKEK(ctx, owner, keyprovider.PurposePII); err != nil {
		t.Fatalf("EnsureKEK: %v", err)
	}
	dek := dek(t)
	w, err := p.WrapDEK(ctx, owner, keyprovider.PurposePII, "dek-1", dek)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	// What is stored is OpenBao's ciphertext, and it names the key version.
	if !strings.HasPrefix(string(w.WrappedKey), "vault:v") {
		t.Fatalf("the wrapped key is %q, which is not a transit ciphertext", string(w.WrappedKey))
	}
	if w.KEKVersion < 1 {
		t.Fatalf("the wrapped key records version %d", w.KEKVersion)
	}
	// And the plaintext data key is nowhere in it.
	if bytesContain(w.WrappedKey, dek) {
		t.Fatal("the wrapped key contains the data key")
	}

	got, err := p.UnwrapDEK(ctx, w, serviceAuthz(owner))
	if err != nil {
		t.Fatalf("UnwrapDEK: %v", err)
	}
	if string(got) != string(dek) {
		t.Fatal("the unwrapped key is not the key that was wrapped")
	}
	if len(sink.all()) != 1 || sink.all()[0].Outcome != keyprovider.OutcomeSuccess {
		t.Fatalf("the unwrap was recorded as %+v", sink.all())
	}
}

// The binding is enforced by the key store, not by us: a wrapped key moved to
// another data-key id, another institution or another purpose does not open
// (TH-39, ciphertext swapping).
func TestTransitRefusesAWrappedKeyMovedElsewhere(t *testing.T) {
	ctx := context.Background()
	p := transit(t, &recorder{})
	owner := "instbound"
	other := "instother"
	for _, o := range []string{owner, other} {
		if _, err := p.EnsureKEK(ctx, o, keyprovider.PurposePII); err != nil {
			t.Fatalf("EnsureKEK %s: %v", o, err)
		}
	}
	if _, err := p.EnsureKEK(ctx, owner, keyprovider.PurposeDocument); err != nil {
		t.Fatalf("EnsureKEK documents: %v", err)
	}

	w, err := p.WrapDEK(ctx, owner, keyprovider.PurposePII, "dek-bound", dek(t))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}

	// Each case says who presents the tampered row, because the two defences
	// are different: the authorization check refuses a caller claiming a key
	// that is not their institution's, and the derivation binding refuses a
	// row that has been *relabelled* so the authorization check passes.
	for name, c := range map[string]struct {
		tamper    func(keyprovider.WrappedDEK) keyprovider.WrappedDEK
		presenter string
	}{
		"another data key's id": {presenter: owner, tamper: func(w keyprovider.WrappedDEK) keyprovider.WrappedDEK {
			w.DEKID = "dek-somebody-elses"
			return w
		}},
		"another institution's, under that institution's own key": {presenter: other,
			tamper: func(w keyprovider.WrappedDEK) keyprovider.WrappedDEK {
				w.OwnerInstitutionID = other
				w.KEKID = strings.Replace(w.KEKID, owner, other, 1)
				return w
			}},
		// The case that matters, and the reason the owner is in the derivation
		// context at all. An attacker who can rewrite a stored row claims the
		// key as their institution's — which satisfies the ownKeysOnly check,
		// because that compares the authorization against the row — while
		// leaving it pointed at the victim's transit key. The key name cannot
		// refuse this: it *is* the victim's key, and OpenBao would use it
		// willingly. Only the derivation binding refuses.
		"claimed as the presenter's own, still pointed at the victim's key": {presenter: other,
			tamper: func(w keyprovider.WrappedDEK) keyprovider.WrappedDEK {
				w.OwnerInstitutionID = other
				return w
			}},
		"another purpose, under that purpose's own key": {presenter: owner,
			tamper: func(w keyprovider.WrappedDEK) keyprovider.WrappedDEK {
				w.Purpose = keyprovider.PurposeDocument
				w.KEKID = strings.Replace(w.KEKID, string(keyprovider.PurposePII), string(keyprovider.PurposeDocument), 1)
				return w
			}},
		// The same attack on the purpose. VERIFICATION_PROCESSING permits both
		// pii and document keys, so relabelling passes authorization and the
		// binding is what refuses it.
		"relabelled as another purpose, still pointed at the pii key": {presenter: owner,
			tamper: func(w keyprovider.WrappedDEK) keyprovider.WrappedDEK {
				w.Purpose = keyprovider.PurposeDocument
				return w
			}},
	} {
		t.Run(name, func(t *testing.T) {
			moved := c.tamper(w)
			if _, err := p.UnwrapDEK(ctx, moved, serviceAuthz(c.presenter)); err == nil {
				t.Fatalf("a wrapped key presented as %s was opened", name)
			}
		})
	}
}

// Rotation moves the wrapped key forward without the data key passing through
// this process, and without invalidating anything encrypted under it.
func TestTransitRewrapsWithoutReleasingTheKey(t *testing.T) {
	ctx := context.Background()
	p := transit(t, &recorder{})
	owner := "instrotate"
	if _, err := p.EnsureKEK(ctx, owner, keyprovider.PurposePII); err != nil {
		t.Fatalf("EnsureKEK: %v", err)
	}
	dek := dek(t)
	w, err := p.WrapDEK(ctx, owner, keyprovider.PurposePII, "dek-rotate", dek)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	before := w.KEKVersion

	after, err := p.RotateKEK(ctx, owner, keyprovider.PurposePII)
	if err != nil {
		t.Fatalf("RotateKEK: %v", err)
	}
	if after <= before {
		t.Fatalf("rotation took the version from %d to %d", before, after)
	}
	// The old wrapping still opens: a rotation is not an outage.
	if _, err := p.UnwrapDEK(ctx, w, serviceAuthz(owner)); err != nil {
		t.Fatalf("a key wrapped before the rotation no longer opens: %v", err)
	}

	moved, err := p.RewrapDEK(ctx, w)
	if err != nil {
		t.Fatalf("RewrapDEK: %v", err)
	}
	if moved.KEKVersion != after {
		t.Fatalf("the rewrapped key is at version %d, want %d", moved.KEKVersion, after)
	}
	got, err := p.UnwrapDEK(ctx, moved, serviceAuthz(owner))
	if err != nil {
		t.Fatalf("UnwrapDEK after rewrap: %v", err)
	}
	if string(got) != string(dek) {
		t.Fatal("the rewrapped key opens to something else")
	}
}

// The purpose-of-use table is the same table, because it is the same code: the
// provider differs only in where the key lives (guard.go).
func TestTransitEnforcesTheSamePurposeOfUseTable(t *testing.T) {
	ctx := context.Background()
	sink := &recorder{}
	p := transit(t, sink)
	owner := "instpurpose"
	if _, err := p.EnsureKEK(ctx, owner, keyprovider.PurposeBiometric); err != nil {
		t.Fatalf("EnsureKEK: %v", err)
	}
	w, err := p.WrapDEK(ctx, owner, keyprovider.PurposeBiometric, "dek-bio", dek(t))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}

	// An institution principal may not open a biometric key — the rule the
	// local keyring enforces, asserted here against the other provider.
	a := serviceAuthz(owner)
	a.PurposeOfUse, a.PrincipalKind = keyprovider.UseCDDReview, keyprovider.KindInstitution
	if _, err := p.UnwrapDEK(ctx, w, a); !errors.Is(err, keyprovider.ErrUnauthorized) {
		t.Fatalf("an institution principal opened a biometric key: %v", err)
	}
	if len(sink.all()) == 0 || sink.all()[len(sink.all())-1].Outcome != keyprovider.OutcomeDenied {
		t.Fatalf("the denial was not recorded: %+v", sink.all())
	}
	// And the denial carries no plaintext, as the record type cannot.
	last := sink.all()[len(sink.all())-1]
	if last.ReasonCode == "" {
		t.Fatal("a denial with no reason code")
	}
}

// Plain HTTP is a development convenience and refused anywhere else, the way
// the local keyring refuses production.
func TestTransitRefusesPlainHTTPOutsideDev(t *testing.T) {
	_, err := keyprovider.NewTransit(keyprovider.TransitConfig{
		Address: "http://bao.internal:8200", Token: "t", Env: "prod", Audit: &recorder{},
	})
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("plain HTTP was accepted with ENV=prod: %v", err)
	}
}

// An unwrap that cannot be recorded is refused, whichever provider holds the
// key: no record, no key.
func TestTransitRefusesAnUnwrapItCannotRecord(t *testing.T) {
	ctx := context.Background()
	p := transit(t, refusingRecorder{})
	owner := "instaudit"
	if _, err := p.EnsureKEK(ctx, owner, keyprovider.PurposePII); err != nil {
		t.Fatalf("EnsureKEK: %v", err)
	}
	w, err := p.WrapDEK(ctx, owner, keyprovider.PurposePII, "dek-audit", dek(t))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	if _, err := p.UnwrapDEK(ctx, w, serviceAuthz(owner)); err == nil {
		t.Fatal("a key was released although the unwrap could not be recorded")
	}
}

// serviceAuthz is the platform processing a session for an institution: the
// (purpose of use, principal kind, institution) triple the §22.7 table permits
// for a pii key. ownKeysOnly is why the institution must be named.
func serviceAuthz(owner string) keyprovider.DecryptAuthorization {
	a := authz(keyprovider.UseVerificationProcessing, keyprovider.KindService)
	a.InstitutionID = owner
	return a
}

func bytesContain(haystack, needle []byte) bool {
	return strings.Contains(string(haystack), string(needle))
}

// refusingRecorder cannot write: an unwrap it is handed must be refused.
type refusingRecorder struct{}

func (refusingRecorder) RecordUnwrap(context.Context, keyprovider.UnwrapRecord) error {
	return errors.New("the audit chain is unavailable")
}
