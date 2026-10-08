package credential_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/portable"
)

func (f *fixture) publisher(t *testing.T, signers credential.Signers, opts credential.PublisherOptions) *credential.Publisher {
	t.Helper()
	opts.RegistryID = f.s.Registry.RegistryID()
	p, err := credential.NewPublisher(f.s.App, f.s.Pool, signers, f.s.Registry, opts)
	must(t, err)
	return p
}

// listOf is a credential's list and index.
func (f *fixture) listOf(t *testing.T, id uuid.UUID) (string, int) {
	t.Helper()
	var (
		list  string
		index int
	)
	must(t, f.s.Pool.QueryRow(context.Background(), `SELECT status_list_id, status_index FROM credentials WHERE credential_id = $1`, id).Scan(&list, &index))
	return list, index
}

// latest reads a list's latest version and checks it the way a relier will:
// the issuer's status_signing signature, and the registry entry anchoring its
// digest. It returns the version and the decoded bits.
func (f *fixture) latest(t *testing.T, list string) (int64, []byte) {
	t.Helper()
	ctx := context.Background()
	l, err := credential.LatestList(ctx, f.s.Pool, f.tn.InstitutionID, list)
	must(t, err)
	obj, err := signing.Verify(signing.Key{KeyID: f.tn.StatusKey.KeyID(), Purpose: signing.PurposeStatusSigning, Algorithm: signing.Ed25519,
		Public: f.tn.StatusKey.PublicKey()}, signing.CtxStatusList, l.SignedBytes, l.Signature)
	must(t, err)
	var p portable.StatusListPayload
	must(t, portable.Strict(obj.Payload, &p))
	bits, err := portable.DecodeBits(p)
	must(t, err)
	if p.ListID != list || p.ListVersion != l.ListVersion || p.Size < portable.MinStatusListSize {
		t.Fatalf("list payload %s v%d size %d", p.ListID, p.ListVersion, p.Size)
	}
	entries, err := trust.Entries(ctx, f.s.Pool, f.s.Registry.RegistryID(), l.RegistryLogSeq, l.RegistryLogSeq)
	must(t, err)
	var body trust.StatusListPublishedBody
	must(t, json.Unmarshal(entries[0].Body, &body))
	sum := sha256.Sum256(l.SignedBytes)
	if entries[0].Type != trust.EntryStatusListPublished || body.ListDigest != base64.RawURLEncoding.EncodeToString(sum[:]) ||
		body.ListVersion != l.ListVersion || body.KeyID != f.tn.StatusKey.KeyID() || body.IssuerInstitutionID != f.tn.InstitutionID.String() {
		t.Fatalf("the anchoring entry %s %+v", entries[0].Type, body)
	}
	return l.ListVersion, bits
}

func entry(t *testing.T, bits []byte, index int) int {
	t.Helper()
	v, err := portable.Entry(bits, index)
	must(t, err)
	return v
}

// 08 §25.2: a list is published when it changes — signed in the bank's own
// agent by its status_signing key, anchored in the registry, each version
// newer than the last — and not otherwise, inside its heartbeat. Its bits say
// ACTIVE, SUSPENDED, REVOKED and SUPERSEDED as the status events do.
func TestListsArePublishedSignedAndAnchored(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	st := f.statuses(t)
	pub := f.publisher(t, f.agents, credential.PublisherOptions{})
	a, _ := f.issued(t)
	b, _ := f.issued(t)
	list, ia := f.listOf(t, a)
	if l2, _ := f.listOf(t, b); l2 != list {
		t.Fatalf("two credentials of one bank in lists %s and %s", list, l2)
	}
	_, ib := f.listOf(t, b)

	if n, err := pub.PublishDue(ctx, []uuid.UUID{f.tn.ID}, 10); err != nil || n != 1 {
		t.Fatalf("published %d: %v", n, err)
	}
	v, bits := f.latest(t, list)
	if v != 1 || entry(t, bits, ia) != portable.StatusActive || entry(t, bits, ib) != portable.StatusActive {
		t.Fatalf("version %d: %d, %d", v, entry(t, bits, ia), entry(t, bits, ib))
	}
	if n, err := pub.PublishDue(ctx, []uuid.UUID{f.tn.ID}, 10); err != nil || n != 0 {
		t.Fatalf("an unchanged list inside its heartbeat was published again: %d, %v", n, err)
	}

	must(t, st.Suspend(ctx, request(f, a, credential.ReasonInvestigation)))
	must(t, st.Revoke(ctx, request(f, b, credential.ReasonIssuerRevoked)))
	if n, err := pub.PublishDue(ctx, []uuid.UUID{f.tn.ID}, 10); err != nil || n != 1 {
		t.Fatalf("published %d after changes: %v", n, err)
	}
	v, bits = f.latest(t, list)
	if v != 2 || entry(t, bits, ia) != portable.StatusSuspended || entry(t, bits, ib) != portable.StatusRevoked {
		t.Fatalf("version %d: %d, %d", v, entry(t, bits, ia), entry(t, bits, ib))
	}
	if n := f.count(t, `SELECT count(*) FROM status_lists WHERE list_id = $1 AND NOT dirty`, list); n != 1 {
		t.Fatal("a published list is still marked changed")
	}
	entries, err := trust.Entries(ctx, f.s.Pool, f.s.Registry.RegistryID(), 1, 0)
	must(t, err)
	if _, err := trust.Project(entries); err != nil {
		t.Fatalf("the registry with its anchored lists: %v", err)
	}
}

// A re-issued credential's predecessor shows SUPERSEDED.
func TestASupersededCredentialShowsSo(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	pub := f.publisher(t, f.agents, credential.PublisherOptions{})
	person := "superseded-" + uuid.NewString()[:8]
	session, block := f.s.Verified(t, f.tn.Tenant, person)
	first := f.request(t, session)
	must(t, f.issuer.Advance(ctx, first))
	second := f.request(t, f.s.Refreshed(t, f.tn.Tenant, person, block))
	must(t, f.issuer.Advance(ctx, second))
	old := *f.job(t, first).credentialID
	list, index := f.listOf(t, old)
	_, err := pub.PublishDue(ctx, []uuid.UUID{f.tn.ID}, 10)
	must(t, err)
	if _, bits := f.latest(t, list); entry(t, bits, index) != portable.StatusSuperseded {
		t.Fatalf("the superseded credential shows %d", entry(t, bits, index))
	}
}

// An unchanged list goes out again before its promised next publication, so a
// relier's freshness bound holds.
func TestAnUnchangedListKeepsItsHeartbeat(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	pub := f.publisher(t, f.agents, credential.PublisherOptions{Heartbeat: 2 * time.Second, Lead: 1500 * time.Millisecond})
	id, _ := f.issued(t)
	list, _ := f.listOf(t, id)
	_, err := pub.PublishDue(ctx, []uuid.UUID{f.tn.ID}, 10)
	must(t, err)
	deadline := time.Now().Add(10 * time.Second)
	for {
		n, err := pub.PublishDue(ctx, []uuid.UUID{f.tn.ID}, 10)
		must(t, err)
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the list was not republished within its heartbeat")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if v, _ := f.latest(t, list); v != 2 {
		t.Fatalf("version %d", v)
	}
}

// Without an ACTIVE status_signing key there is nothing to publish with: the
// list waits before trying again, rather than failing on every tick.
func TestAListWithoutAStatusKeyWaits(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	pub := f.publisher(t, f.agents, credential.PublisherOptions{})
	f.issued(t)
	k, err := trust.LoadKey(ctx, f.s.Pool, f.s.Registry.RegistryID(), f.tn.StatusKey.KeyID())
	must(t, err)
	must(t, f.s.Governance.DeclareKeyCompromise(ctx, trust.KeyCompromiseRequest{KeyID: k.KeyID, CompromisedSinceLogSeq: k.RegisteredLogSeq,
		Principal: "prin_gov", CommandID: uuid.NewString()}))
	if n, err := pub.PublishDue(ctx, []uuid.UUID{f.tn.ID}, 10); err == nil || n != 0 {
		t.Fatalf("published %d with no status key: %v", n, err)
	}
	if n, err := pub.PublishDue(ctx, []uuid.UUID{f.tn.ID}, 10); err != nil || n != 0 {
		t.Fatalf("a failed list was retried at once: %d, %v", n, err)
	}
}

// meddling runs a change while the list is being signed.
type meddling struct {
	inner  credential.Signers
	before func()
}

func (m *meddling) Sign(ctx context.Context, inst uuid.UUID, keyID string, signed []byte, jobID string) (credential.Signature, error) {
	if m.before != nil {
		m.before()
		m.before = nil
	}
	return m.inner.Sign(ctx, inst, keyID, signed, jobID)
}

// A status change while a version is being signed is not lost: the list stays
// marked changed, and the next run publishes it.
func TestAChangeDuringPublicationIsNotLost(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	st := f.statuses(t)
	id, _ := f.issued(t)
	list, index := f.listOf(t, id)
	m := &meddling{inner: f.agents, before: func() { must(t, st.Revoke(ctx, request(f, id, credential.ReasonIssuerRevoked))) }}
	pub := f.publisher(t, m, credential.PublisherOptions{})
	_, err := pub.PublishDue(ctx, []uuid.UUID{f.tn.ID}, 10)
	must(t, err)
	if v, bits := f.latest(t, list); v != 1 || entry(t, bits, index) != portable.StatusActive {
		t.Fatalf("the first version: %d", v)
	}
	if n, err := pub.PublishDue(ctx, []uuid.UUID{f.tn.ID}, 10); err != nil || n != 1 {
		t.Fatalf("the change was lost: %d, %v", n, err)
	}
	if v, bits := f.latest(t, list); v != 2 || entry(t, bits, index) != portable.StatusRevoked {
		t.Fatalf("the second version: %d", v)
	}
}
