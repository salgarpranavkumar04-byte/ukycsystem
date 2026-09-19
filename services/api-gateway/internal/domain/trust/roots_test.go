package trust_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/trust"
)

// A registry signs nothing until a pinned root has certified its key, and the
// first thing it may append is that certification.
func TestTheRegistryRefusesAnUncertifiedSigner(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, err := trust.NewLog(e.app, e.pool, e.signer, e.roots, newRegistryID(), e.platform, "svc_trust")
	must(t, err)

	if _, err := l.Append(ctx, trust.EntryKeyRetired, testBody{Note: "before any certification"}); !errors.Is(err, trust.ErrUncertified) {
		t.Fatalf("an uncertified key appended: %v", err)
	}
	// A certification of some other key does not certify this one.
	other := newSigner(t, "platform/registry_ops/other")
	if _, err := l.Append(ctx, trust.EntryRootCertification, e.certify(t, l.RegistryID(), other)); !errors.Is(err, trust.ErrUncertified) {
		t.Fatalf("a certification of another key let this one sign: %v", err)
	}
	if _, _, err := l.IssueCheckpoint(ctx); err != nil {
		t.Fatalf("checkpointing an empty registry: %v", err)
	}
	if got := e.entries(t, l); len(got) != 0 {
		t.Fatalf("%d entries were written by an uncertified key", len(got))
	}
}

// A certification the pinned roots did not sign is refused before it is
// written, and cannot be smuggled in to vouch for a key.
func TestACertificationTheRootsDidNotSignIsRefused(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, err := trust.NewLog(e.app, e.pool, e.signer, e.roots, newRegistryID(), e.platform, "svc_trust")
	must(t, err)

	_, rogueKey, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	rogue, err := signing.NewLocalSigner("platform/trust_root/v1", signing.PurposeTrustRoot, rogueKey)
	must(t, err)
	forged, err := trust.SignCertification(rogue, trust.Certification{
		RegistryID: l.RegistryID(), CertifiedKeyID: e.signer.KeyID(), Purpose: "registry_ops", Alg: "Ed25519",
		PublicKey: b64(e.signer.PublicKey()), NotBeforeSeq: 1, NotAfter: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	must(t, err)
	if _, err := l.Append(ctx, trust.EntryRootCertification, forged); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("a certification signed by a root with the pinned key id but another key: %v", err)
	}

	altered := e.certify(t, l.RegistryID(), e.signer)
	altered.Purpose = "trust_log"
	if _, err := l.Append(ctx, trust.EntryRootCertification, altered); err == nil {
		t.Fatal("a certification altered after the root signed it was appended")
	}
	if got := e.entries(t, l); len(got) != 0 {
		t.Fatalf("%d entries were written", len(got))
	}
}

// Planned rotation of the registry key: the root certifies the successor, the
// old key is withdrawn from a position on, and the log verifies throughout —
// the old key's entries before the position, the new key's after.
func TestAWithdrawnPlatformKeyStopsSigning(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	old := e.registry(t)
	e.append(t, old, 2)

	successor := newSigner(t, "platform/registry_ops/v2")
	_, err := old.Append(ctx, trust.EntryRootCertification, e.certify(t, old.RegistryID(), successor))
	must(t, err)
	next, err := trust.NewLog(e.app, e.pool, successor, e.roots, old.RegistryID(), e.platform, "svc_trust")
	must(t, err)

	cutoff := int64(len(e.entries(t, old)) + 1)
	_, err = next.Append(ctx, trust.EntryRootCertification, e.certify(t, old.RegistryID(), e.signer, func(c *trust.Certification) {
		c.RevokedFromSeq = cutoff
	}))
	must(t, err)
	e.append(t, next, 2)

	if _, err := old.Append(ctx, trust.EntryKeyRetired, testBody{Note: "after withdrawal"}); !errors.Is(err, trust.ErrUncertified) {
		t.Fatalf("the withdrawn key still appends: %v", err)
	}
	if _, _, err := old.IssueCheckpoint(ctx); !errors.Is(err, trust.ErrUncertified) {
		t.Fatalf("the withdrawn key still signs checkpoints: %v", err)
	}
	if _, did, err := next.IssueCheckpoint(ctx); err != nil || !did {
		t.Fatalf("the successor cannot checkpoint: %v", err)
	}
	all := e.entries(t, old)
	must(t, e.verify(t, old, all))

	// An entry the withdrawn key had signed at or after the cutoff would no
	// longer verify: re-sign the successor's first entry with the old key.
	keys := e.keys(t, old, all)
	if _, ok := keys.RegistryOpsKey(e.signer.KeyID(), cutoff); ok {
		t.Fatalf("the old key still resolves at entry %d", cutoff)
	}
	if _, ok := keys.RegistryOpsKey(e.signer.KeyID(), cutoff-1); !ok {
		t.Fatalf("the old key no longer resolves before the cutoff")
	}
}

// A certification past its not_after stops new signatures, though what the key
// already signed keeps verifying: log positions, not clocks, decide that.
func TestAnExpiredCertificationStopsNewSignatures(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, err := trust.NewLog(e.app, e.pool, e.signer, e.roots, newRegistryID(), e.platform, "svc_trust")
	must(t, err)
	expired := e.certify(t, l.RegistryID(), e.signer, func(c *trust.Certification) {
		c.NotAfter = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	})
	if _, err := l.Append(ctx, trust.EntryRootCertification, expired); !errors.Is(err, trust.ErrUncertified) {
		t.Fatalf("a key whose certification has ended appended: %v", err)
	}
}

// A platform key's certification lasts at most 90 days, and is renewed by a
// fresh certification of the same key before it ends. The registry keeps
// signing on the renewal after the first one has ended; the ended one must not
// shadow it.
func TestARenewedCertificationKeepsTheRegistrySigning(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, err := trust.NewLog(e.app, e.pool, e.signer, e.roots, newRegistryID(), e.platform, "svc_trust")
	must(t, err)
	shortLived := e.certify(t, l.RegistryID(), e.signer, func(c *trust.Certification) {
		c.NotAfter = time.Now().Add(2 * time.Second).UTC().Format(time.RFC3339)
	})
	_, err = l.Append(ctx, trust.EntryRootCertification, shortLived)
	must(t, err)
	_, err = l.Append(ctx, trust.EntryRootCertification, e.certify(t, l.RegistryID(), e.signer))
	must(t, err)
	time.Sleep(2500 * time.Millisecond)
	if _, err := l.Append(ctx, trust.EntryKeyRetired, testBody{Note: "after the first certification ended"}); err != nil {
		t.Fatalf("the renewed key no longer appends: %v", err)
	}
	if _, did, err := l.IssueCheckpoint(ctx); err != nil || !did {
		t.Fatalf("the renewed key no longer checkpoints: %v", err)
	}
	must(t, e.verify(t, l, e.entries(t, l)))
}

// A certification speaks for one trust domain.
func TestACertificationIsBoundToItsRegistry(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, err := trust.NewLog(e.app, e.pool, e.signer, e.roots, newRegistryID(), e.platform, "svc_trust")
	must(t, err)
	foreign := e.certify(t, newRegistryID(), e.signer)
	if _, err := l.Append(ctx, trust.EntryRootCertification, foreign); !errors.Is(err, trust.ErrForeignEntry) {
		t.Fatalf("another registry's certification was appended: %v", err)
	}
}

// A certification cannot reach back before the entry that records it, so a
// key certified late does not retroactively vouch for what came before.
func TestACertificationCannotReachBack(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.registry(t)
	e.append(t, l, 3)
	late := newSigner(t, "platform/registry_ops/late")
	at, err := l.Append(ctx, trust.EntryRootCertification, e.certify(t, l.RegistryID(), late))
	must(t, err)
	keys := e.keys(t, l, e.entries(t, l))
	if _, ok := keys.RegistryOpsKey(late.KeyID(), at.LogSeq-1); ok {
		t.Fatal("a certification with not_before_seq 1 vouched for entries before it")
	}
	if _, ok := keys.RegistryOpsKey(late.KeyID(), at.LogSeq); !ok {
		t.Fatal("the certification does not hold from its own entry")
	}
}

func TestPinnedRootsAreParsedStrictly(t *testing.T) {
	_, pub, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	good := "root/v1=" + b64(pub.Public().(ed25519.PublicKey))
	if roots, err := trust.ParseRoots(good + ", root/v2=" + b64(pub.Public().(ed25519.PublicKey))); err != nil || len(roots) != 2 {
		t.Fatalf("two roots: %v, %v", roots, err)
	}
	for _, bad := range []string{"", "root/v1", "=abc", "root/v1=not-base64!", "root/v1=" + b64([]byte("short")),
		good + "," + good + "," + good} {
		if _, err := trust.ParseRoots(bad); err == nil {
			t.Fatalf("%q was accepted as pinned roots", bad)
		}
	}
}

// Only the offline root certifies, and only platform purposes.
func TestOnlyTheRootCertifiesPlatformKeys(t *testing.T) {
	e := newEnv(t)
	c := trust.Certification{
		RegistryID: "test-x", CertifiedKeyID: "k", Purpose: "registry_ops", Alg: "Ed25519",
		PublicKey: b64(e.signer.PublicKey()), NotBeforeSeq: 1, NotAfter: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
	if _, err := trust.SignCertification(e.signer, c); err == nil {
		t.Fatal("a registry_ops key certified a platform key")
	}
	for _, purpose := range []string{"credential_signing", "status_signing", "institution_admin", "trust_root"} {
		c.Purpose = purpose
		if _, err := trust.SignCertification(e.root, c); err == nil {
			t.Fatalf("the root certified a %s key", purpose)
		}
	}
}
