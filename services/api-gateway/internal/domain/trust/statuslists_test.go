package trust_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
)

// publisher is a bank with an ACTIVE status_signing key.
func (e *env) publisher(t *testing.T) (*issuer, *signing.LocalSigner) {
	t.Helper()
	is := e.issuer(t)
	k := is.bank.signingKey(t, signing.PurposeStatusSigning, 1)
	_, _, err := is.gov.RegisterKey(context.Background(), is.bank.registration(t, is.log, is.gov, k, nil))
	must(t, err)
	activate(t, is.gov, k.KeyID())
	return is, k
}

func statusList(t *testing.T, listID string, version int64, size int) portable.StatusListPayload {
	t.Helper()
	bits := make([]byte, size*portable.BitsPerEntry/8)
	must(t, portable.SetEntry(bits, 7, portable.StatusRevoked))
	encoded, err := portable.EncodeBits(bits)
	must(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	return portable.StatusListPayload{ListID: listID, ListVersion: version, BitsPerEntry: portable.BitsPerEntry, Size: size,
		Encoding: portable.StatusListEncoding, Bits: encoded, PublishedAt: now.Format(time.RFC3339),
		NextPublicationBy: now.Add(15 * time.Minute).Format(time.RFC3339)}
}

func signedList(t *testing.T, issuerID, keyID string, signer *signing.LocalSigner, p any) ([]byte, []byte) {
	t.Helper()
	signed, err := signing.Build(signing.CtxStatusList,
		signing.Header{Typ: portable.StatusListHeaderType, IssuerInstitutionID: issuerID, KeyID: keyID, Alg: signing.Ed25519}, p)
	must(t, err)
	sig, err := signer.Sign(signed)
	must(t, err)
	return signed, sig
}

func anchor(e *env, l *trust.Log, signed, sig []byte) (trust.Entry, error) {
	var out trust.Entry
	err := e.app.RunUnit(context.Background(), func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx); err != nil {
			return err
		}
		var err error
		out, err = l.AnchorStatusListIn(ctx, u, signed, sig)
		return err
	})
	return out, err
}

// 08 §25.2: the registry anchors a list version signed by its issuer's ACTIVE
// status_signing key — a digest, the list and version, and the key — and the
// same bytes again return the same entry.
func TestAStatusListIsAnchored(t *testing.T) {
	e := newEnv(t)
	is, key := e.publisher(t)
	id := is.bank.id.String()
	signed, sig := signedList(t, id, key.KeyID(), key, statusList(t, "sl-a", 1, portable.MinStatusListSize))
	entry, err := anchor(e, is.log, signed, sig)
	must(t, err)
	var body map[string]any
	must(t, json.Unmarshal(entry.Body, &body))
	if entry.Type != trust.EntryStatusListPublished || len(body) != 5 || body["list_id"] != "sl-a" || body["key_id"] != key.KeyID() {
		t.Fatalf("entry %s %v", entry.Type, body)
	}
	before := e.entryCount(t, is.log)
	again, err := anchor(e, is.log, signed, sig)
	must(t, err)
	if again.LogSeq != entry.LogSeq || e.entryCount(t, is.log) != before {
		t.Fatal("anchoring the same version again appended an entry")
	}
	e.agrees(t, is.log)
}

// Only a well-formed list, signed by its issuer's own ACTIVE status_signing
// key, newer than the last version anchored, is anchored.
func TestTheRegistryAnchorsOnlyValidLists(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	is, key := e.publisher(t)
	id := is.bank.id.String()
	v1, v1sig := signedList(t, id, key.KeyID(), key, statusList(t, "sl-b", 1, portable.MinStatusListSize))
	_, err := anchor(e, is.log, v1, v1sig)
	must(t, err)
	before := e.entryCount(t, is.log)

	refused := func(name, reason string, signed, sig []byte) {
		t.Helper()
		_, err := anchor(e, is.log, signed, sig)
		var fe *fsm.Error
		if !errors.As(err, &fe) || fe.Reason != reason {
			t.Errorf("%s: got %v, want %s", name, err, reason)
		}
	}
	again, againSig := signedList(t, id, key.KeyID(), key, statusList(t, "sl-b", 1, portable.MinStatusListSize*2))
	refused("another list under a version already anchored", trust.ReasonListVersionStale, again, againSig)
	small, smallSig := signedList(t, id, key.KeyID(), key, statusList(t, "sl-b", 2, 1024))
	refused("a list below the herd size", trust.ReasonStatusListMalformed, small, smallSig)
	good, _ := signedList(t, id, key.KeyID(), key, statusList(t, "sl-b", 2, portable.MinStatusListSize))
	refused("bytes not in canonical form", trust.ReasonStatusListMalformed, append([]byte(" "), good...), v1sig)
	byCredKey, byCredKeySig := signedList(t, id, is.key.KeyID(), is.key, statusList(t, "sl-b", 2, portable.MinStatusListSize))
	refused("a credential key", trust.ReasonKeyWrongPurpose, byCredKey, byCredKeySig)
	forged, forgedSig := signedList(t, id, key.KeyID(), is.key, statusList(t, "sl-b", 2, portable.MinStatusListSize))
	refused("a signature by another key", trust.ReasonSignatureInvalid, forged, forgedSig)
	if n := e.entryCount(t, is.log); n != before {
		t.Fatalf("refused lists added %d entries", n-before)
	}

	// A list signed before its key was revoked is not anchored after.
	other, otherKey := e.publisher(t)
	late, lateSig := signedList(t, other.bank.id.String(), otherKey.KeyID(), otherKey, statusList(t, "sl-late", 1, portable.MinStatusListSize))
	k, err := trust.LoadKey(ctx, e.pool, other.log.RegistryID(), otherKey.KeyID())
	must(t, err)
	must(t, other.gov.DeclareKeyCompromise(ctx, trust.KeyCompromiseRequest{KeyID: k.KeyID, CompromisedSinceLogSeq: k.RegisteredLogSeq,
		Principal: gov, CommandID: uuid.NewString()}))
	refused = func(name, reason string, signed, sig []byte) {
		t.Helper()
		_, err := anchor(e, other.log, signed, sig)
		var fe *fsm.Error
		if !errors.As(err, &fe) || fe.Reason != reason {
			t.Errorf("%s: got %v, want %s", name, err, reason)
		}
	}
	refused("a list under a revoked key", trust.ReasonKeyNotActive, late, lateSig)

	// A suspended issuer still publishes — its revocations must reach
	// reliers — but a revoked one does not.
	must(t, is.gov.Suspend(ctx, decision(is.bank.id, "SUPERVISORY_HOLD")))
	v2, v2sig := signedList(t, id, key.KeyID(), key, statusList(t, "sl-b", 2, portable.MinStatusListSize))
	_, err = anchor(e, is.log, v2, v2sig)
	must(t, err)
	must(t, is.gov.Revoke(ctx, decision(is.bank.id, "FRAUD_CONFIRMED")))
	v3, v3sig := signedList(t, id, key.KeyID(), key, statusList(t, "sl-b", 3, portable.MinStatusListSize))
	if _, err := anchor(e, is.log, v3, v3sig); err == nil {
		t.Error("a revoked issuer's list was anchored")
	}
	e.agrees(t, is.log)
}

// A log that says a list was anchored under a key not the issuer's ACTIVE
// status_signing key, or out of version order, does not project.
func TestTheProjectionRefusesAForgedListEntry(t *testing.T) {
	e := newEnv(t)
	is, key := e.publisher(t)
	signed, sig := signedList(t, is.bank.id.String(), key.KeyID(), key, statusList(t, "sl-c", 2, portable.MinStatusListSize))
	_, err := anchor(e, is.log, signed, sig)
	must(t, err)
	entries := e.entries(t, is.log)
	if _, err := trust.Project(entries); err != nil {
		t.Fatalf("the true log: %v", err)
	}
	last := entries[len(entries)-1]
	forge := func(edit func(b *trust.StatusListPublishedBody)) []trust.Entry {
		var b trust.StatusListPublishedBody
		must(t, json.Unmarshal(last.Body, &b))
		edit(&b)
		raw, err := json.Marshal(b)
		must(t, err)
		f := last
		f.LogSeq, f.Body = last.LogSeq+1, raw
		return append(append([]trust.Entry{}, entries...), f)
	}
	for name, forged := range map[string][]trust.Entry{
		"an earlier version":   forge(func(b *trust.StatusListPublishedBody) { b.ListVersion = 1 }),
		"the same version":     forge(func(*trust.StatusListPublishedBody) {}),
		"a credential key":     forge(func(b *trust.StatusListPublishedBody) { b.ListVersion, b.KeyID = 3, is.key.KeyID() }),
		"an unknown issuer":    forge(func(b *trust.StatusListPublishedBody) { b.ListVersion, b.IssuerInstitutionID = 3, uuid.NewString() }),
		"a digest of no shape": forge(func(b *trust.StatusListPublishedBody) { b.ListVersion, b.ListDigest = 3, "short" }),
	} {
		if _, err := trust.Project(forged); err == nil {
			t.Errorf("%s projected", name)
		}
	}
}
