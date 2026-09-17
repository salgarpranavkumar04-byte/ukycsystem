package keyprovider_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ukyc/services/api-gateway/internal/crypto/envelope"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
)

// recorder is an in-memory audit sink.
type recorder struct {
	mu      sync.Mutex
	records []keyprovider.UnwrapRecord
	fail    error
}

func (r *recorder) RecordUnwrap(_ context.Context, rec keyprovider.UnwrapRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil {
		return r.fail
	}
	r.records = append(r.records, rec)
	return nil
}

func (r *recorder) all() []keyprovider.UnwrapRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]keyprovider.UnwrapRecord(nil), r.records...)
}

func (r *recorder) last(t *testing.T) keyprovider.UnwrapRecord {
	t.Helper()
	all := r.all()
	if len(all) == 0 {
		t.Fatal("nothing was recorded")
	}
	return all[len(all)-1]
}

const institution = "inst01"

func newProvider(t *testing.T, opts ...keyprovider.Option) (*keyprovider.LocalKeyringProvider, *recorder, string) {
	t.Helper()

	root := t.TempDir()
	audit := &recorder{}
	p, err := keyprovider.NewLocalKeyring(root, "dev", audit, opts...)
	if err != nil {
		t.Fatalf("NewLocalKeyring: %v", err)
	}
	for _, purpose := range keyprovider.KEKPurposes() {
		if _, err := p.GenerateKEK(institution, purpose); err != nil {
			t.Fatalf("GenerateKEK(%s): %v", purpose, err)
		}
	}
	return p, audit, root
}

func authz(use keyprovider.PurposeOfUse, kind keyprovider.PrincipalKind) keyprovider.DecryptAuthorization {
	return keyprovider.DecryptAuthorization{
		TenantID:      "tnt_01",
		Principal:     "prin_01",
		PrincipalKind: kind,
		InstitutionID: institution,
		PurposeOfUse:  use,
		ObjectType:    "ovd_record",
		ObjectID:      "ovd_01",
		BasisRef:      "ses_01",
		RequestID:     "req_01",
	}
}

func dek(t *testing.T) []byte {
	t.Helper()
	k, err := envelope.NewDEK()
	if err != nil {
		t.Fatalf("NewDEK: %v", err)
	}
	return k
}

// ---------------------------------------------------------------- start-up

func TestTheLocalKeyringRefusesToRunInProduction(t *testing.T) {
	// A key in a file on the application's own filesystem is not custody. The
	// provider must not come up at all rather than quietly protect nothing.
	for _, env := range []string{"prod", "PROD", "Prod", " prod "} {
		if _, err := keyprovider.NewLocalKeyring(t.TempDir(), env, &recorder{}); err == nil {
			t.Errorf("the local keyring started with ENV=%q", env)
		}
	}
	for _, env := range []string{"dev", "test", "ci"} {
		if _, err := keyprovider.NewLocalKeyring(t.TempDir(), env, &recorder{}); err != nil {
			t.Errorf("the local keyring refused ENV=%q: %v", env, err)
		}
	}
}

func TestAProviderCannotBeBuiltWithoutAnAuditSink(t *testing.T) {
	// Unwrapping without a record is the capability the audit design exists to
	// constrain, so it must not be constructible.
	if _, err := keyprovider.NewLocalKeyring(t.TempDir(), "dev", nil); err == nil {
		t.Fatal("a provider was built with no audit sink")
	}
	if _, err := keyprovider.NewLocalKeyring("", "dev", &recorder{}); err == nil {
		t.Fatal("a provider was built with no secrets path")
	}
}

// ---------------------------------------------------------------- wrap/unwrap

func TestWrapAndUnwrapRoundTrip(t *testing.T) {
	p, audit, _ := newProvider(t)
	ctx := context.Background()
	key := dek(t)

	w, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_01", key)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	if string(w.WrappedKey) == string(key) {
		t.Fatal("the wrapped key is the plaintext key")
	}
	if w.KEKVersion != 1 {
		t.Fatalf("wrapped under version %d, want 1", w.KEKVersion)
	}

	got, err := p.UnwrapDEK(ctx, w, authz(keyprovider.UseCDDReview, keyprovider.KindInstitution))
	if err != nil {
		t.Fatalf("UnwrapDEK: %v", err)
	}
	if string(got) != string(key) {
		t.Fatal("the unwrapped key is not the one wrapped")
	}

	rec := audit.last(t)
	if rec.Outcome != keyprovider.OutcomeSuccess {
		t.Fatalf("recorded outcome %q", rec.Outcome)
	}
	if rec.DEKID != "dek_01" || rec.PurposeOfUse != keyprovider.UseCDDReview {
		t.Fatalf("record is %+v", rec)
	}
}

func TestAWrappedKeyCannotBeOpenedByAnotherInstitution(t *testing.T) {
	p, _, _ := newProvider(t)
	ctx := context.Background()

	w, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_01", dek(t))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}

	foreign := authz(keyprovider.UseCDDReview, keyprovider.KindInstitution)
	foreign.InstitutionID = "inst99"

	if _, err := p.UnwrapDEK(ctx, w, foreign); !errors.Is(err, keyprovider.ErrUnauthorized) {
		t.Fatalf("got %v, want ErrUnauthorized", err)
	}
}

func TestWrappingRequiresAKeyring(t *testing.T) {
	p, _, _ := newProvider(t)
	if _, err := p.WrapDEK(context.Background(), "inst99", keyprovider.PurposePII, "dek_01", dek(t)); !errors.Is(err, keyprovider.ErrNoSuchKEK) {
		t.Fatalf("got %v, want ErrNoSuchKEK", err)
	}
}

func TestWrapRejectsBadInput(t *testing.T) {
	p, _, _ := newProvider(t)
	ctx := context.Background()

	if _, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "", dek(t)); err == nil {
		t.Error("WrapDEK accepted an empty data key id")
	}
	if _, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_01", make([]byte, 16)); err == nil {
		t.Error("WrapDEK accepted a 16-byte data key")
	}
	if _, err := p.WrapDEK(ctx, institution, "made_up", "dek_01", dek(t)); err == nil {
		t.Error("WrapDEK accepted an unknown key purpose")
	}
	if _, err := p.WrapDEK(ctx, "../../etc", keyprovider.PurposePII, "dek_01", dek(t)); err == nil {
		t.Error("WrapDEK accepted an institution id that walks out of the keyring")
	}
}

// ---------------------------------------------------------------- authorization

func TestThePurposeOfUseTableIsEnforced(t *testing.T) {
	p, _, _ := newProvider(t)
	ctx := context.Background()

	// Every purpose of use against every key purpose and principal kind. The
	// expected answer is read from the table's own declaration, so a rule has
	// to be stated twice to take effect.
	for _, use := range keyprovider.PurposesOfUse() {
		permittedKeys := map[keyprovider.KEKPurpose]bool{}
		for _, k := range use.KeyPurposes() {
			permittedKeys[k] = true
		}
		permittedKinds := map[keyprovider.PrincipalKind]bool{}
		for _, k := range use.PrincipalKinds() {
			permittedKinds[k] = true
		}

		for _, keyPurpose := range keyprovider.KEKPurposes() {
			for _, kind := range []keyprovider.PrincipalKind{
				keyprovider.KindInstitution, keyprovider.KindService, keyprovider.KindInstitutionAdmin,
			} {
				w, err := p.WrapDEK(ctx, institution, keyPurpose, "dek_"+string(keyPurpose), dek(t))
				if err != nil {
					t.Fatalf("WrapDEK: %v", err)
				}

				_, err = p.UnwrapDEK(ctx, w, authz(use, kind))
				want := permittedKeys[keyPurpose] && permittedKinds[kind]
				if got := err == nil; got != want {
					t.Errorf("%s with a %s key as %s: allowed=%v, want %v (%s)",
						use, keyPurpose, kind, got, want, use.Doc())
				}
			}
		}
	}
}

func TestAnUnknownPurposeOfUsePermitsNothing(t *testing.T) {
	// Deny by default: adding a flow without adding its rule must fail closed.
	p, audit, _ := newProvider(t)
	ctx := context.Background()

	w, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_01", dek(t))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}

	if _, err := p.UnwrapDEK(ctx, w, authz("BECAUSE_I_NEED_IT", keyprovider.KindService)); err == nil {
		t.Fatal("an unknown purpose of use unwrapped a key")
	}
	if rec := audit.last(t); rec.ReasonCode != keyprovider.ReasonUnknownPurpose {
		t.Fatalf("reason code is %q, want %s", rec.ReasonCode, keyprovider.ReasonUnknownPurpose)
	}
}

func TestBiometricKeysAreNotReachableByAnInstitutionPrincipal(t *testing.T) {
	// Holder biometric material is opened by the transfer orchestrator, never
	// by a bank's own API key: the issuer must not be able to pull the template
	// it enrolled back out on demand.
	p, _, _ := newProvider(t)
	ctx := context.Background()

	w, err := p.WrapDEK(ctx, institution, keyprovider.PurposeBiometric, "dek_bio", dek(t))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}

	for _, use := range keyprovider.PurposesOfUse() {
		if use == keyprovider.UseRetentionExport {
			continue // legal-hold export is the one admin path, by design
		}
		if _, err := p.UnwrapDEK(ctx, w, authz(use, keyprovider.KindInstitution)); err == nil {
			t.Errorf("an institution principal opened a biometric key under %s", use)
		}
	}
}

func TestAnIncompleteAuthorizationIsDeniedAndRecorded(t *testing.T) {
	p, audit, _ := newProvider(t)
	ctx := context.Background()

	w, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_01", dek(t))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}

	for name, mutate := range map[string]func(keyprovider.DecryptAuthorization) keyprovider.DecryptAuthorization{
		"no principal": func(a keyprovider.DecryptAuthorization) keyprovider.DecryptAuthorization { a.Principal = ""; return a },
		"no institution": func(a keyprovider.DecryptAuthorization) keyprovider.DecryptAuthorization {
			a.InstitutionID = ""
			return a
		},
		"no object type": func(a keyprovider.DecryptAuthorization) keyprovider.DecryptAuthorization { a.ObjectType = ""; return a },
		"no object id":   func(a keyprovider.DecryptAuthorization) keyprovider.DecryptAuthorization { a.ObjectID = ""; return a },
		"no kind": func(a keyprovider.DecryptAuthorization) keyprovider.DecryptAuthorization {
			a.PrincipalKind = ""
			return a
		},
	} {
		t.Run(name, func(t *testing.T) {
			before := len(audit.all())
			if _, err := p.UnwrapDEK(ctx, w, mutate(authz(keyprovider.UseCDDReview, keyprovider.KindInstitution))); err == nil {
				t.Fatalf("UnwrapDEK accepted an authorization with %s", name)
			}
			if len(audit.all()) != before+1 {
				t.Fatal("a denial was not recorded")
			}
		})
	}
}

// ---------------------------------------------------------------- audit

func TestEveryUnwrapAttemptIsRecordedAndCarriesNoPlaintext(t *testing.T) {
	p, audit, _ := newProvider(t)
	ctx := context.Background()

	secret := dek(t)
	w, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_01", secret)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}

	if _, err := p.UnwrapDEK(ctx, w, authz(keyprovider.UseCDDReview, keyprovider.KindInstitution)); err != nil {
		t.Fatalf("UnwrapDEK: %v", err)
	}
	if _, err := p.UnwrapDEK(ctx, w, authz(keyprovider.UseHolderMatch, keyprovider.KindService)); err == nil {
		t.Fatal("a mismatched purpose unwrapped a key")
	}

	records := audit.all()
	if len(records) != 2 {
		t.Fatalf("%d records, want one per attempt", len(records))
	}
	if records[0].Outcome != keyprovider.OutcomeSuccess || records[1].Outcome != keyprovider.OutcomeDenied {
		t.Fatalf("outcomes are %q and %q", records[0].Outcome, records[1].Outcome)
	}

	// The record must not be able to carry the key or the plaintext.
	for _, rec := range records {
		rendered := rec.DEKID + rec.Principal + rec.ObjectID + rec.BasisRef + rec.RequestID + rec.ReasonCode
		if strings.Contains(rendered, string(secret)) {
			t.Fatal("an audit record carries key material")
		}
	}
}

func TestAnUnwrapThatCannotBeRecordedIsRefused(t *testing.T) {
	// No record, no key. Otherwise an attacker who can break the audit sink
	// gets unlogged decryption, which is the best possible position to be in.
	root := t.TempDir()
	audit := &recorder{}
	p, err := keyprovider.NewLocalKeyring(root, "dev", audit)
	if err != nil {
		t.Fatalf("NewLocalKeyring: %v", err)
	}
	if _, err := p.GenerateKEK(institution, keyprovider.PurposePII); err != nil {
		t.Fatalf("GenerateKEK: %v", err)
	}

	ctx := context.Background()
	w, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_01", dek(t))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}

	audit.fail = errors.New("audit store unreachable")
	got, err := p.UnwrapDEK(ctx, w, authz(keyprovider.UseCDDReview, keyprovider.KindInstitution))
	if err == nil {
		t.Fatal("a key was unwrapped although the attempt could not be recorded")
	}
	if got != nil {
		t.Fatal("a key was returned alongside the error")
	}
}

// ---------------------------------------------------------------- rotation

func TestRewrapMovesTheKeyWithoutInvalidatingCiphertext(t *testing.T) {
	// The property that makes rotation affordable: rewrapping touches the
	// wrapped-key table only, and every ciphertext stays readable.
	p, _, _ := newProvider(t)
	ctx := context.Background()

	key := dek(t)
	w, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_01", key)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}

	aad := envelope.DataAAD{
		TenantID: "tnt_01", InstitutionID: institution, ObjectType: "identity_block",
		ObjectID: "blk_01", Field: "claims", SchemaVersion: 1, DEKID: "dek_01",
	}
	sealed, err := envelope.Seal(key, aad, []byte("claims that must survive a rotation"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	if _, err := p.GenerateKEK(institution, keyprovider.PurposePII); err != nil {
		t.Fatalf("GenerateKEK: %v", err)
	}

	rewrapped, err := p.RewrapDEK(ctx, w)
	if err != nil {
		t.Fatalf("RewrapDEK: %v", err)
	}
	if rewrapped.KEKVersion != 2 {
		t.Fatalf("rewrapped to version %d, want 2", rewrapped.KEKVersion)
	}
	if string(rewrapped.WrappedKey) == string(w.WrappedKey) {
		t.Fatal("the wrapped key did not change")
	}

	back, err := p.UnwrapDEK(ctx, rewrapped, authz(keyprovider.UseCDDReview, keyprovider.KindInstitution))
	if err != nil {
		t.Fatalf("UnwrapDEK after rewrap: %v", err)
	}

	plaintext, err := envelope.Open(back, aad, sealed)
	if err != nil {
		t.Fatalf("ciphertext sealed before the rotation no longer opens: %v", err)
	}
	if string(plaintext) != "claims that must survive a rotation" {
		t.Fatalf("plaintext after rotation is %q", plaintext)
	}
}

func TestRewrapIsANoOpWhenAlreadyCurrent(t *testing.T) {
	p, _, _ := newProvider(t)
	ctx := context.Background()

	w, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_01", dek(t))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	again, err := p.RewrapDEK(ctx, w)
	if err != nil {
		t.Fatalf("RewrapDEK: %v", err)
	}
	if string(again.WrappedKey) != string(w.WrappedKey) {
		t.Fatal("rewrapping an already-current key changed it")
	}
}

func TestNewWrapsUseTheCurrentVersionAndOldOnesStillOpen(t *testing.T) {
	p, _, _ := newProvider(t)
	ctx := context.Background()

	old, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_old", dek(t))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	if _, err := p.GenerateKEK(institution, keyprovider.PurposePII); err != nil {
		t.Fatalf("GenerateKEK: %v", err)
	}

	fresh, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_new", dek(t))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	if fresh.KEKVersion != 2 {
		t.Fatalf("a new wrap used version %d, want the current 2", fresh.KEKVersion)
	}

	// The old wrap must keep working until it is rewrapped, or a rotation
	// would be an outage.
	if _, err := p.UnwrapDEK(ctx, old, authz(keyprovider.UseCDDReview, keyprovider.KindInstitution)); err != nil {
		t.Fatalf("a key wrapped under the previous version no longer opens: %v", err)
	}
}

func TestDestroyingAKEKMakesItsDataUnrecoverable(t *testing.T) {
	// Crypto-shredding. This is the mechanism behind "delete the customer's
	// data" when the ciphertext is also in backups.
	p, _, _ := newProvider(t)
	ctx := context.Background()

	w, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_01", dek(t))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	if _, err := p.GenerateKEK(institution, keyprovider.PurposePII); err != nil {
		t.Fatalf("GenerateKEK: %v", err)
	}
	if err := p.DestroyKEK(institution, keyprovider.PurposePII, 1); err != nil {
		t.Fatalf("DestroyKEK: %v", err)
	}

	if _, err := p.UnwrapDEK(ctx, w, authz(keyprovider.UseCDDReview, keyprovider.KindInstitution)); err == nil {
		t.Fatal("a key wrapped under a destroyed KEK still unwrapped")
	}
}

// ---------------------------------------------------------------- key files

func TestAWorldReadableKeyFileIsRefused(t *testing.T) {
	// A key another local account can read is a key that is already shared.
	p, _, root := newProvider(t)
	path := filepath.Join(root, "keyring", institution, string(keyprovider.PurposePII), "v1.key")

	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	// A fresh provider, so the earlier read is not served from cache.
	fresh, err := keyprovider.NewLocalKeyring(root, "dev", &recorder{})
	if err != nil {
		t.Fatalf("NewLocalKeyring: %v", err)
	}
	if _, err := fresh.WrapDEK(context.Background(), institution, keyprovider.PurposePII, "dek_01", dek(t)); err == nil {
		t.Fatal("a world-readable key file was accepted")
	}
	_ = p
}

func TestGeneratedKeyFilesAreNotReadableByOthers(t *testing.T) {
	_, _, root := newProvider(t)

	for _, purpose := range keyprovider.KEKPurposes() {
		path := filepath.Join(root, "keyring", institution, string(purpose), "v1.key")
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			t.Errorf("%s has mode %#o; it must not be readable by group or others", path, perm)
		}
	}
}

func TestGenerateKEKNeverOverwritesAnExistingVersion(t *testing.T) {
	// Overwriting a key version silently destroys every DEK wrapped under it.
	p, _, root := newProvider(t)

	path := filepath.Join(root, "keyring", institution, string(keyprovider.PurposePII), "v1.key")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}

	if _, err := p.GenerateKEK(institution, keyprovider.PurposePII); err != nil {
		t.Fatalf("GenerateKEK: %v", err)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if string(before) != string(after) {
		t.Fatal("generating a new version overwrote the existing one")
	}
}

func TestGeneratedKeysAreDistinct(t *testing.T) {
	p, _, root := newProvider(t)
	if _, err := p.GenerateKEK(institution, keyprovider.PurposePII); err != nil {
		t.Fatalf("GenerateKEK: %v", err)
	}

	dir := filepath.Join(root, "keyring", institution, string(keyprovider.PurposePII))
	v1, err := os.ReadFile(filepath.Join(dir, "v1.key"))
	if err != nil {
		t.Fatalf("read v1: %v", err)
	}
	v2, err := os.ReadFile(filepath.Join(dir, "v2.key"))
	if err != nil {
		t.Fatalf("read v2: %v", err)
	}
	if string(v1) == string(v2) {
		t.Fatal("two key versions are identical")
	}
	if len(v1) != keyprovider.KEKSize {
		t.Fatalf("a key file holds %d bytes, want %d", len(v1), keyprovider.KEKSize)
	}
}

func TestCurrentKEKReportsTheHighestVersion(t *testing.T) {
	p, _, _ := newProvider(t)
	ctx := context.Background()

	id, version, err := p.CurrentKEK(ctx, institution, keyprovider.PurposePII)
	if err != nil {
		t.Fatalf("CurrentKEK: %v", err)
	}
	if version != 1 || id == "" {
		t.Fatalf("CurrentKEK gave %s v%d", id, version)
	}

	for range 3 {
		if _, err := p.GenerateKEK(institution, keyprovider.PurposePII); err != nil {
			t.Fatalf("GenerateKEK: %v", err)
		}
	}
	_, version, err = p.CurrentKEK(ctx, institution, keyprovider.PurposePII)
	if err != nil {
		t.Fatalf("CurrentKEK: %v", err)
	}
	if version != 4 {
		t.Fatalf("current version is %d, want 4", version)
	}
}

// ---------------------------------------------------------------- rate limit

func TestBiometricUnwrapsAreRateLimitedPerPrincipal(t *testing.T) {
	limiter := keyprovider.NewTokenBucket(3, time.Minute)
	p, audit, _ := newProvider(t, keyprovider.WithLimiter(limiter))
	ctx := context.Background()

	w, err := p.WrapDEK(ctx, institution, keyprovider.PurposeBiometric, "dek_bio", dek(t))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	a := authz(keyprovider.UseHolderMatch, keyprovider.KindService)

	for i := range 3 {
		if _, err := p.UnwrapDEK(ctx, w, a); err != nil {
			t.Fatalf("unwrap %d was refused: %v", i+1, err)
		}
	}
	if _, err := p.UnwrapDEK(ctx, w, a); !errors.Is(err, keyprovider.ErrRateLimited) {
		t.Fatalf("got %v, want ErrRateLimited", err)
	}
	if rec := audit.last(t); rec.ReasonCode != keyprovider.ReasonRateLimited {
		t.Fatalf("reason code is %q", rec.ReasonCode)
	}

	// Another principal has its own ceiling.
	other := a
	other.Principal = "prin_02"
	if _, err := p.UnwrapDEK(ctx, w, other); err != nil {
		t.Fatalf("a second principal was caught by the first one's limit: %v", err)
	}
}

func TestPIIUnwrapsAreNotRateLimited(t *testing.T) {
	// The ceiling exists to stop bulk extraction of biometric and document
	// material. Applying it to ordinary claim reads would break review work.
	limiter := keyprovider.NewTokenBucket(1, time.Minute)
	p, _, _ := newProvider(t, keyprovider.WithLimiter(limiter))
	ctx := context.Background()

	w, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_01", dek(t))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	a := authz(keyprovider.UseCDDReview, keyprovider.KindInstitution)

	for i := range 5 {
		if _, err := p.UnwrapDEK(ctx, w, a); err != nil {
			t.Fatalf("PII unwrap %d was rate-limited: %v", i+1, err)
		}
	}
}

func TestTheLimiterWindowExpires(t *testing.T) {
	now := time.Now()
	limiter := keyprovider.NewTokenBucket(2, time.Minute).WithClock(func() time.Time { return now })

	for i := range 2 {
		if !limiter.Allow("p", keyprovider.PurposeBiometric) {
			t.Fatalf("attempt %d was refused inside the ceiling", i+1)
		}
	}
	if limiter.Allow("p", keyprovider.PurposeBiometric) {
		t.Fatal("the third attempt was allowed inside the window")
	}

	now = now.Add(2 * time.Minute)
	if !limiter.Allow("p", keyprovider.PurposeBiometric) {
		t.Fatal("the window did not expire")
	}
}

func TestTheLimiterSeparatesKeyPurposes(t *testing.T) {
	limiter := keyprovider.NewTokenBucket(1, time.Minute)
	if !limiter.Allow("p", keyprovider.PurposeBiometric) {
		t.Fatal("the first biometric attempt was refused")
	}
	if !limiter.Allow("p", keyprovider.PurposeDocument) {
		t.Fatal("a document attempt was caught by the biometric ceiling")
	}
}

func TestConcurrentUnwrapsAreSafe(t *testing.T) {
	p, audit, _ := newProvider(t)
	ctx := context.Background()

	w, err := p.WrapDEK(ctx, institution, keyprovider.PurposePII, "dek_01", dek(t))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	a := authz(keyprovider.UseCDDReview, keyprovider.KindInstitution)

	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.UnwrapDEK(ctx, w, a); err != nil {
				t.Errorf("UnwrapDEK: %v", err)
			}
		}()
	}
	wg.Wait()

	if got := len(audit.all()); got != 20 {
		t.Fatalf("%d records for 20 unwraps", got)
	}
}
