package credential_test

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/snapshot"
	"ukyc/services/api-gateway/internal/verifier"
)

// relier is Bank B: a snapshot provider over the registry, pinning its roots,
// and the isolated verifier fed from it.
type relier struct {
	t        *testing.T
	f        *fixture
	provider *trust.SnapshotProvider
	v        *verifier.Verifier
}

func (f *fixture) relier(t *testing.T) *relier {
	t.Helper()
	p, err := trust.NewSnapshotProvider(f.s.Pool, f.s.Registry.RegistryID(), f.s.Roots)
	must(t, err)
	v, err := verifier.New(verifier.Config{Environment: "dev"})
	must(t, err)
	return &relier{t: t, f: f, provider: p, v: v}
}

// snapshot checkpoints the registry and takes the relier's next snapshot.
func (r *relier) snapshot() snapshot.Snapshot {
	r.t.Helper()
	ctx := context.Background()
	_, _, err := r.f.s.Registry.IssueCheckpoint(ctx)
	must(r.t, err)
	last, _ := r.v.Accepted()
	s, err := r.provider.Latest(ctx, last)
	must(r.t, err)
	return s
}

func (r *relier) envelope(credentialID uuid.UUID) verifier.Envelope {
	r.t.Helper()
	v, err := credential.Load(context.Background(), r.f.s.Pool, r.f.tn.ID, credentialID)
	must(r.t, err)
	rs, err := base64.RawURLEncoding.DecodeString(v.Receipt.SignedBytes)
	must(r.t, err)
	rsig, err := base64.RawURLEncoding.DecodeString(v.Receipt.Sig)
	must(r.t, err)
	return verifier.Envelope{Signed: v.SignedBytes, Sig: v.Signature, ReceiptSigned: rs, ReceiptSig: rsig}
}

func (r *relier) verify(name string, id uuid.UUID, verdict verifier.Verdict, reason string) verifier.Result {
	r.t.Helper()
	res := r.v.Verify(r.envelope(id), r.snapshot())
	if res.Verdict != verdict || (reason != "" && (len(res.ReasonCodes) == 0 || res.ReasonCodes[0] != reason)) {
		r.t.Fatalf("%s: %s %v, want %s %s", name, res.Verdict, res.ReasonCodes, verdict, reason)
	}
	return res
}

// status publishes the credential's list, and reads it as the relier does.
func (r *relier) status(id uuid.UUID) verifier.StatusResult {
	r.t.Helper()
	ctx := context.Background()
	pub, err := credential.NewPublisher(r.f.s.App, r.f.s.Pool, r.f.agents, r.f.s.Registry, credential.PublisherOptions{RegistryID: r.f.s.Registry.RegistryID()})
	must(r.t, err)
	_, err = pub.PublishDue(ctx, []uuid.UUID{r.f.tn.ID}, 10)
	must(r.t, err)
	res := r.v.Verify(r.envelope(id), r.snapshot())
	if res.Payload == nil {
		r.t.Fatalf("the credential did not parse: %+v", res)
	}
	l, err := credential.LatestList(ctx, r.f.s.Pool, r.f.tn.InstitutionID, res.Payload.Status.ListID)
	must(r.t, err)
	last, _ := r.v.Accepted()
	snap, err := r.provider.Latest(ctx, last)
	must(r.t, err)
	return r.v.Status(*res.Payload, r.f.tn.InstitutionID.String(), l.SignedBytes, l.Signature, snap)
}

// Bank B verifies Bank A's credential with nothing of Bank A's or the
// platform's but bytes: the credential and its receipt, a snapshot of the
// registry at a signed checkpoint, and the status list. It is VALID and
// ACTIVE; revoked, the list says so; and the verdict names the issuer, key
// and positions.
func TestAReliersVerifierAcceptsWhatTheIssuerIssued(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	r := f.relier(t)
	id, _ := f.issued(t)
	res := r.verify("an issued credential", id, verifier.Valid, "")
	if res.IssuerInstitution != f.tn.InstitutionID.String() || res.KeyID != f.tn.CredentialKey.KeyID() || res.ReceiptLogSeq == 0 {
		t.Fatalf("result %+v", res)
	}
	if _, err := r.v.Validity(*res.Payload); err != nil {
		t.Fatalf("validity: %v", err)
	}
	if s := r.status(id); s.Verdict != verifier.Valid || s.Status != verifier.StatusActive {
		t.Fatalf("status %+v", s)
	}
	must(t, f.statuses(t).Revoke(ctx, request(f, id, credential.ReasonIssuerRevoked)))
	if s := r.status(id); s.Verdict != verifier.Valid || s.Status != verifier.StatusRevoked {
		t.Fatalf("after revocation: %+v", s)
	}
}

// §26.1 and the Key Compromise Procedure, from the relier's side: a planned
// rotation leaves the old key's credentials VALID; a declared compromise makes
// the new key's credentials SUSPECT, by position, while the old key's stay
// VALID.
func TestRotationAndCompromiseChangeTheVerdictAsDesigned(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	r := f.relier(t)
	old, _ := f.issued(t)
	r.verify("before rotation", old, verifier.Valid, "")

	v2 := f.s.RegisterKey(t, f.tn.InstitutionID, f.tn.Admin, signing.PurposeCredentialSigning, 2, f.tn.CredentialKey)
	f.s.ActivateKey(t, v2.KeyID())
	f.agents.Add(t, f.tn.InstitutionID, "dev", f.tn.CredentialKey, v2, f.tn.StatusKey)
	r.verify("the rotated key's credential", old, verifier.Valid, "")
	fresh, _ := f.issued(t)
	res := r.verify("a credential under the new key", fresh, verifier.Valid, "")
	if res.KeyID != v2.KeyID() {
		t.Fatalf("issued under %s after the rotation", res.KeyID)
	}

	k, err := trust.LoadKey(ctx, f.s.Pool, f.s.Registry.RegistryID(), v2.KeyID())
	must(t, err)
	must(t, f.s.Governance.DeclareKeyCompromise(ctx, trust.KeyCompromiseRequest{KeyID: v2.KeyID(),
		CompromisedSinceLogSeq: k.RegisteredLogSeq, Principal: "prin_gov", CommandID: uuid.NewString()}))
	r.verify("the compromised key's credential", fresh, verifier.Suspect, verifier.ReasonCompromiseWindow)
	r.verify("the old key's credential", old, verifier.Valid, "")
}

// The provider will not hand a verifier a registry behind what it accepted.
func TestTheProviderRefusesToGoBack(t *testing.T) {
	f := newFixture(t, false)
	r := f.relier(t)
	id, _ := f.issued(t)
	r.verify("an issued credential", id, verifier.Valid, "")
	accepted, _ := r.v.Accepted()
	ahead := accepted
	ahead.TreeSize += 1000
	if _, err := r.provider.Latest(context.Background(), ahead); !errors.Is(err, trust.ErrRegistryBehind) {
		t.Fatalf("the provider served a registry behind the verifier: %v", err)
	}
}

// A verifier reading the registry's API is handed entries past the latest
// checkpoint. Its snapshot is the checkpoint's: what was logged after it is
// not in the snapshot, and a credential logged after it is UNKNOWN until a
// newer checkpoint covers it.
func TestASnapshotEndsAtItsCheckpoint(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	r := f.relier(t)
	before, _ := f.issued(t)
	cp, _, err := f.s.Registry.IssueCheckpoint(ctx)
	must(t, err)
	after, _ := f.issued(t)
	entries, err := trust.Entries(ctx, f.s.Pool, f.s.Registry.RegistryID(), 1, 0)
	must(t, err)
	if int64(len(entries)) <= cp.TreeSize {
		t.Fatal("nothing was logged after the checkpoint")
	}
	s, err := trust.SnapshotAt(f.s.Registry.RegistryID(), f.s.Roots, cp, entries, snapshot.Checkpoint{})
	must(t, err)
	if s.Checkpoint.TreeSize != cp.TreeSize || int64(len(s.Links)) != cp.TreeSize {
		t.Fatalf("a snapshot of %d entries with %d links, for a checkpoint of %d", s.Checkpoint.TreeSize, len(s.Links), cp.TreeSize)
	}
	if res := r.v.Verify(r.envelope(before), s); res.Verdict != verifier.Valid {
		t.Fatalf("logged before the checkpoint: %+v", res)
	}
	if res := r.v.Verify(r.envelope(after), s); res.Verdict != verifier.Unknown || res.ReasonCodes[0] != verifier.ReasonReceiptAhead {
		t.Fatalf("logged after the checkpoint: %+v", res)
	}
	if _, err := trust.SnapshotAt(f.s.Registry.RegistryID(), f.s.Roots, cp, entries[:cp.TreeSize-1], snapshot.Checkpoint{}); err == nil {
		t.Fatal("a snapshot was taken from fewer entries than its checkpoint covers")
	}
	ahead := s.Checkpoint
	ahead.TreeSize++
	if _, err := trust.SnapshotAt(f.s.Registry.RegistryID(), f.s.Roots, cp, entries, ahead); !errors.Is(err, trust.ErrRegistryBehind) {
		t.Fatalf("a snapshot behind what the verifier accepted: %v", err)
	}
}
