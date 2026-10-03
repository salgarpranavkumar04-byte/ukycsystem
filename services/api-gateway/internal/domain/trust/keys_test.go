package trust_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/signingkey"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// activeBank registers, proves and approves an institution.
func activeBank(t *testing.T, l *trust.Log, g *trust.Governance, name string) *bank {
	t.Helper()
	ctx := context.Background()
	reg, b := register(t, g, name)
	must(t, g.SubmitAdminProof(ctx, trust.AdminProofRequest{InstitutionID: reg.InstitutionID, Nonce: reg.Nonce,
		Signature: b.prove(t, l.RegistryID(), reg.Nonce), Principal: gov, CommandID: uuid.NewString()}))
	approve := decision(reg.InstitutionID, "DUE_DILIGENCE_COMPLETE")
	approve.CanIssue = true
	must(t, g.Approve(ctx, approve))
	return b
}

// signingKey is a new key of the bank's, named the way its keyring names it.
func (b *bank) signingKey(t *testing.T, purpose signing.Purpose, version int) *signing.LocalSigner {
	t.Helper()
	return key(t, fmt.Sprintf("%s.%s.v%d", b.id, purpose, version), purpose)
}

// cosign has the bank's agent co-sign with its admin key.
func (b *bank) cosign(t *testing.T, signed []byte) []byte {
	t.Helper()
	resp, err := b.agent.Sign(agent.SignRequest{SigningObject: base64.RawURLEncoding.EncodeToString(signed),
		Authorization: agent.Authorization{JobID: "cosign", RequestID: uuid.NewString(), RequestedBy: "bank-admin"}})
	must(t, err)
	sig, err := base64.RawURLEncoding.DecodeString(resp.Signature)
	must(t, err)
	return sig
}

func nonceFor(t *testing.T, g *trust.Governance, b *bank) string {
	t.Helper()
	n, _, err := g.IssueKeyNonce(context.Background(), b.id, uuid.NewString())
	must(t, err)
	return n
}

// registration builds a complete, correctly signed request for k, replacing
// prev when prev is not nil.
func (b *bank) registration(t *testing.T, l *trust.Log, g *trust.Governance, k, prev *signing.LocalSigner) trust.KeyRegistrationRequest {
	t.Helper()
	r := trust.KeyRecord{
		RegistryID: l.RegistryID(), InstitutionID: b.id.String(), KeyID: k.KeyID(), Purpose: string(k.Purpose()),
		Alg: string(signing.Ed25519), PublicKey: base64.RawURLEncoding.EncodeToString(k.PublicKey()), Environment: "dev",
		ValidUntil: time.Now().Add(180 * 24 * time.Hour).UTC().Format(time.RFC3339), RegistryNonce: nonceFor(t, g, b),
	}
	if prev != nil {
		r.PreviousKeyID = prev.KeyID()
	}
	return b.signed(t, r, k, prev)
}

// signed signs a record: proof of possession by k, the admin co-signature,
// and continuity by prev.
func (b *bank) signed(t *testing.T, r trust.KeyRecord, k, prev *signing.LocalSigner) trust.KeyRegistrationRequest {
	t.Helper()
	pop, err := r.PoP()
	must(t, err)
	popSig, err := k.Sign(pop)
	must(t, err)
	cosign, err := r.Cosign(b.admin.KeyID())
	must(t, err)
	req := trust.KeyRegistrationRequest{Record: r, PoPSignature: popSig, AdminSignature: b.cosign(t, cosign),
		InstitutionID: b.id, Principal: "prin_bank-admin", CommandID: uuid.NewString()}
	if prev != nil {
		cont, err := r.Continuity()
		must(t, err)
		req.ContinuitySignature, err = prev.Sign(cont)
		must(t, err)
	}
	return req
}

func activate(t *testing.T, g *trust.Governance, keyID string) {
	t.Helper()
	must(t, g.ActivateKey(context.Background(), trust.KeyDecisionRequest{KeyID: keyID, Principal: gov, CommandID: uuid.NewString()}))
}

func (e *env) key(t *testing.T, l *trust.Log, keyID string) trust.KeyRow {
	t.Helper()
	k, err := trust.LoadKey(context.Background(), e.pool, l.RegistryID(), keyID)
	must(t, err)
	return k
}

// agrees checks the signing_keys table is exactly what the log says.
func (e *env) agrees(t *testing.T, l *trust.Log) trust.Projection {
	t.Helper()
	entries := e.entries(t, l)
	must(t, e.verify(t, l, entries))
	p, err := trust.Project(entries)
	must(t, err)
	for id, got := range p.Keys {
		row := e.key(t, l, id)
		row.TenantID = uuid.Nil
		row.ValidUntil, got.ValidUntil = row.ValidUntil.UTC(), got.ValidUntil.UTC()
		if fmt.Sprint(row) != fmt.Sprint(got) {
			t.Fatalf("key %s:\n the log says   %+v\n the table says %+v", id, got, row)
		}
	}
	return p
}

func (e *env) entryCount(t *testing.T, l *trust.Log) int { return len(e.entries(t, l)) }

// §26.1 end to end: register and activate a key, rotate it with a continuity
// signature, and let the sweep retire the old one. Rotation moves the old key
// to RETIRING and the new one to ACTIVE in one unit, and no log position has
// two ACTIVE keys.
func TestAKeyIsRegisteredActivatedRotatedAndRetired(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Rotating Bank")

	v1 := b.signingKey(t, signing.PurposeCredentialSigning, 1)
	k, replayed, err := g.RegisterKey(ctx, b.registration(t, l, g, v1, nil))
	must(t, err)
	if replayed || k.State != signingkey.StateRegistered || k.RegisteredLogSeq == 0 {
		t.Fatalf("after registration: %+v (replayed %v)", k, replayed)
	}
	activate(t, g, v1.KeyID())

	v2 := b.signingKey(t, signing.PurposeCredentialSigning, 2)
	_, _, err = g.RegisterKey(ctx, b.registration(t, l, g, v2, v1))
	must(t, err)
	if old := e.key(t, l, v1.KeyID()); old.State != signingkey.StateActive {
		t.Fatalf("registering a successor moved the active key to %s", old.State)
	}
	activate(t, g, v2.KeyID())

	old, cur := e.key(t, l, v1.KeyID()), e.key(t, l, v2.KeyID())
	if old.State != signingkey.StateRetiring || old.SuccessorKeyID != v2.KeyID() || cur.State != signingkey.StateActive {
		t.Fatalf("after rotation: old %s (successor %q), new %s", old.State, old.SuccessorKeyID, cur.State)
	}
	if old.RetiringLogSeq+1 != cur.ActivatedLogSeq {
		t.Fatalf("retiring at %d, successor active at %d: not adjacent positions of one unit", old.RetiringLogSeq, cur.ActivatedLogSeq)
	}

	// Inside the grace window nothing retires; after it, the sweep does, once.
	n, err := g.RetireDue(ctx, time.Hour, 10)
	must(t, err)
	if n != 0 {
		t.Fatalf("retired %d keys inside the grace window", n)
	}
	n, err = g.RetireDue(ctx, 0, 10)
	must(t, err)
	if n != 1 {
		t.Fatalf("retired %d keys, want 1", n)
	}
	if n, _ := g.RetireDue(ctx, 0, 10); n != 0 {
		t.Fatalf("a second sweep retired %d more", n)
	}
	if old := e.key(t, l, v1.KeyID()); old.State != signingkey.StateRetired || old.RetiredLogSeq == 0 {
		t.Fatalf("after the sweep: %+v", old)
	}
	p := e.agrees(t, l)
	if len(p.Keys) != 2 {
		t.Fatalf("the log has %d keys", len(p.Keys))
	}
}

// T-SIG-14: a key without the institution-admin co-signature, or with a reused
// nonce, is refused — and so is every other broken signature. A refusal
// appends nothing.
func TestAKeyNeedsEverySignatureAndAnUnusedNonce(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Careful Bank")
	other := activeBank(t, l, g, "Other Bank")
	v1 := b.signingKey(t, signing.PurposeCredentialSigning, 1)

	refused := func(name string, req trust.KeyRegistrationRequest, code fsm.Code) {
		t.Helper()
		before := e.entryCount(t, l)
		if _, _, err := g.RegisterKey(ctx, req); !fsm.IsCode(err, code) {
			t.Errorf("%s: %v, want %s", name, err, code)
		}
		if after := e.entryCount(t, l); after != before {
			t.Errorf("%s: a refused registration appended %d entries", name, after-before)
		}
	}

	req := b.registration(t, l, g, v1, nil)
	noCosign := req
	noCosign.AdminSignature = nil
	refused("no co-signature", noCosign, fsm.CodePreconditionFailed)

	// Co-signed by the other bank's admin key.
	foreign := req
	cosign, err := req.Record.Cosign(b.admin.KeyID())
	must(t, err)
	foreign.AdminSignature, err = other.admin.Sign(cosign)
	must(t, err)
	refused("co-signed by another institution's admin key", foreign, fsm.CodePreconditionFailed)

	// The proof of possession made by some other key.
	badPoP := req
	pop, err := req.Record.PoP()
	must(t, err)
	badPoP.PoPSignature, err = b.signingKey(t, signing.PurposeCredentialSigning, 9).Sign(pop)
	must(t, err)
	refused("proof of possession by another key", badPoP, fsm.CodePreconditionFailed)

	// The record altered after it was signed.
	altered := req
	altered.Record.ValidUntil = time.Now().Add(300 * 24 * time.Hour).UTC().Format(time.RFC3339)
	refused("a record altered after signing", altered, fsm.CodePreconditionFailed)

	// Another institution's nonce, with every signature right.
	r := req.Record
	r.RegistryNonce = nonceFor(t, g, other)
	refused("another institution's nonce", b.signed(t, r, v1, nil), fsm.CodePreconditionFailed)

	// Registering in another institution's name: the other bank's admin key
	// co-signs a record naming this bank, with the other bank's own nonce. The
	// key would land on the other bank's row while the log names this one.
	named := req.Record
	named.RegistryNonce = nonceFor(t, g, other)
	namedPoP, err := named.PoP()
	must(t, err)
	namedCosign, err := named.Cosign(other.admin.KeyID())
	must(t, err)
	namedReq := trust.KeyRegistrationRequest{Record: named, InstitutionID: other.id, Principal: "prin_other-admin", CommandID: uuid.NewString()}
	namedReq.PoPSignature, err = v1.Sign(namedPoP)
	must(t, err)
	namedReq.AdminSignature, err = other.admin.Sign(namedCosign)
	must(t, err)
	refused("a record naming another institution", namedReq, fsm.CodePreconditionFailed)

	// The real one; then a second key reusing its nonce.
	_, _, err = g.RegisterKey(ctx, req)
	must(t, err)
	status := b.signingKey(t, signing.PurposeStatusSigning, 1)
	reuse := b.registration(t, l, g, status, nil)
	reuse.Record.RegistryNonce = req.Record.RegistryNonce
	refused("a reused nonce", b.signed(t, reuse.Record, status, nil), fsm.CodePreconditionFailed)

	// Shapes the registry does not admit.
	for name, mutate := range map[string]func(*trust.KeyRecord){
		"a key id that is not path-safe": func(r *trust.KeyRecord) { r.KeyID = b.id.String() + "/status_signing/v2" },
		"an institution_admin key":       func(r *trust.KeyRecord) { r.Purpose = string(signing.PurposeInstitutionAdmin) },
		"another environment":            func(r *trust.KeyRecord) { r.Environment = "prod" },
		"a validity beyond twelve months": func(r *trust.KeyRecord) {
			r.ValidUntil = time.Now().Add(400 * 24 * time.Hour).UTC().Format(time.RFC3339)
		},
	} {
		rr := b.registration(t, l, g, status, nil).Record
		mutate(&rr)
		refused(name, b.signed(t, rr, status, nil), fsm.CodePreconditionFailed)
	}

	// The institution's admin key is not a signing key as well.
	adminAsKey := b.registration(t, l, g, status, nil).Record
	adminAsKey.KeyID, adminAsKey.PublicKey = b.id.String()+".credential_signing.v8", base64.RawURLEncoding.EncodeToString(b.admin.PublicKey())
	adminPoP, err := adminAsKey.PoP()
	must(t, err)
	adminReq := b.signed(t, adminAsKey, status, nil)
	adminReq.PoPSignature, err = b.admin.Sign(adminPoP)
	must(t, err)
	refused("the admin public key as a signing key", adminReq, fsm.CodePreconditionFailed)

	// The same key again is a replay; a new id for the same public key, or the
	// same id for a new key, is a conflict.
	again := b.registration(t, l, g, v1, nil)
	if _, replayed, err := g.RegisterKey(ctx, again); err != nil || !replayed {
		t.Fatalf("registering the same key again: replayed %v, %v", replayed, err)
	}
	twin := b.registration(t, l, g, v1, nil)
	twin.Record.KeyID = b.id.String() + ".credential_signing.v7"
	refused("the same public key under a new id", b.signed(t, twin.Record, v1, nil), fsm.CodePreconditionFailed)
	impostor := b.registration(t, l, g, b.signingKey(t, signing.PurposeCredentialSigning, 1), nil)
	refused("a new key under a registered id", impostor, fsm.CodePreconditionFailed)
	e.agrees(t, l)
}

// A rotation needs the working key's agreement: without a continuity
// signature, or with one by the wrong key, or replacing a key that is not the
// active one, the registration is refused.
func TestARotationNeedsTheActiveKeysContinuitySignature(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Continuity Bank")
	v1 := b.signingKey(t, signing.PurposeStatusSigning, 1)
	_, _, err := g.RegisterKey(ctx, b.registration(t, l, g, v1, nil))
	must(t, err)
	activate(t, g, v1.KeyID())
	v2 := b.signingKey(t, signing.PurposeStatusSigning, 2)

	cases := map[string]trust.KeyRegistrationRequest{}
	missing := b.registration(t, l, g, v2, v1)
	missing.ContinuitySignature = nil
	cases["no continuity signature"] = missing

	wrong := b.registration(t, l, g, v2, v1)
	cont, err := wrong.Record.Continuity()
	must(t, err)
	wrong.ContinuitySignature, err = v2.Sign(cont)
	must(t, err)
	cases["continuity signed by the new key itself"] = wrong

	cases["replacing nothing while a key is active"] = b.registration(t, l, g, v2, nil)
	for name, req := range cases {
		if _, _, err := g.RegisterKey(ctx, req); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, _, err = g.RegisterKey(ctx, b.registration(t, l, g, v2, v1))
	must(t, err)
	e.agrees(t, l)
}

// Activation is governance's, needs an ACTIVE institution, and retires only
// the key the registration replaces.
func TestActivationRules(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Activation Bank")
	v1 := b.signingKey(t, signing.PurposeCredentialSigning, 1)
	_, _, err := g.RegisterKey(ctx, b.registration(t, l, g, v1, nil))
	must(t, err)

	must(t, g.Suspend(ctx, decision(b.id, "INVESTIGATION")))
	if err := g.ActivateKey(ctx, trust.KeyDecisionRequest{KeyID: v1.KeyID(), Principal: gov, CommandID: uuid.NewString()}); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("activating a key of a suspended institution: %v", err)
	}
	must(t, g.Reinstate(ctx, decision(b.id, "INVESTIGATION_CLOSED")))
	activate(t, g, v1.KeyID())

	// Two successors of v1 are registered; activating one retires v1, after
	// which the other replaces a key that is no longer the active one.
	v2, v3 := b.signingKey(t, signing.PurposeCredentialSigning, 2), b.signingKey(t, signing.PurposeCredentialSigning, 3)
	_, _, err = g.RegisterKey(ctx, b.registration(t, l, g, v2, v1))
	must(t, err)
	_, _, err = g.RegisterKey(ctx, b.registration(t, l, g, v3, v1))
	must(t, err)
	activate(t, g, v2.KeyID())
	if err := g.ActivateKey(ctx, trust.KeyDecisionRequest{KeyID: v3.KeyID(), Principal: gov, CommandID: uuid.NewString()}); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("activating a key that replaces a retired one: %v", err)
	}
	must(t, g.RejectKey(ctx, trust.KeyDecisionRequest{KeyID: v3.KeyID(), ReasonCode: "SUPERSEDED_REQUEST", Principal: gov, CommandID: uuid.NewString()}))
	if err := g.ActivateKey(ctx, trust.KeyDecisionRequest{KeyID: v3.KeyID(), Principal: gov, CommandID: uuid.NewString()}); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("activating a rejected key: %v", err)
	}

	// The database holds the invariant on its own, too.
	_, err = e.pool.Exec(ctx, `UPDATE signing_keys SET state = 'ACTIVE' WHERE registry_id = $1 AND key_id = $2`, l.RegistryID(), v1.KeyID())
	if err == nil {
		t.Fatal("the database accepted two ACTIVE keys for one institution and purpose")
	}
	e.agrees(t, l)
}

// An institution revokes its own key with its admin key's co-signature;
// governance declares a compromise from a log position.
func TestRevocationAndCompromise(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Revoking Bank")
	other := activeBank(t, l, g, "Bystander Bank")
	v1, s1 := b.signingKey(t, signing.PurposeCredentialSigning, 1), b.signingKey(t, signing.PurposeStatusSigning, 1)
	for _, k := range []*signing.LocalSigner{v1, s1} {
		_, _, err := g.RegisterKey(ctx, b.registration(t, l, g, k, nil))
		must(t, err)
		activate(t, g, k.KeyID())
	}

	rec := trust.RevocationRecord{RegistryID: l.RegistryID(), InstitutionID: b.id.String(), KeyID: s1.KeyID(),
		RevocationReason: trust.RevocationAdministrative}
	signed, err := rec.Cosign(b.admin.KeyID())
	must(t, err)
	revoke := func(r trust.RevocationRecord, sig []byte, caller uuid.UUID) error {
		return g.RevokeKey(ctx, trust.KeyRevocationRequest{Record: r, AdminSignature: sig, InstitutionID: caller,
			Principal: "prin_bank-admin", CommandID: uuid.NewString()})
	}
	forged, err := other.admin.Sign(signed)
	must(t, err)
	if err := revoke(rec, forged, b.id); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("a revocation co-signed by another institution's admin key: %v", err)
	}
	stranger := rec
	stranger.InstitutionID = other.id.String()
	strangerSigned, err := stranger.Cosign(other.admin.KeyID())
	must(t, err)
	if err := revoke(stranger, other.cosign(t, strangerSigned), other.id); !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("an institution revoking another's key: %v", err)
	}
	must(t, revoke(rec, b.cosign(t, signed), b.id))
	if k := e.key(t, l, s1.KeyID()); k.State != signingkey.StateRevoked || k.RevocationReason != trust.RevocationAdministrative {
		t.Fatalf("after revocation: %+v", k)
	}

	registered := e.key(t, l, v1.KeyID()).RegisteredLogSeq
	head := int64(e.entryCount(t, l))
	for _, since := range []int64{0, registered - 1, head + 1} {
		err := g.DeclareKeyCompromise(ctx, trust.KeyCompromiseRequest{KeyID: v1.KeyID(), CompromisedSinceLogSeq: since, Principal: gov, CommandID: uuid.NewString()})
		if !fsm.IsCode(err, fsm.CodePreconditionFailed) {
			t.Errorf("compromised since %d (registered %d, head %d): %v", since, registered, head, err)
		}
	}
	must(t, g.DeclareKeyCompromise(ctx, trust.KeyCompromiseRequest{KeyID: v1.KeyID(), CompromisedSinceLogSeq: registered + 1,
		Principal: gov, CommandID: uuid.NewString()}))
	k := e.key(t, l, v1.KeyID())
	if k.State != signingkey.StateRevoked || k.RevocationReason != trust.RevocationCompromised || k.CompromisedSinceLogSeq != registered+1 {
		t.Fatalf("after the declaration: %+v", k)
	}
	e.agrees(t, l)
}

// Revoking an institution revokes every key it could still sign with, and
// rejects every key still awaiting approval, in the same unit.
func TestRevokingAnInstitutionRevokesItsKeys(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Doomed Bank")
	v1, s1 := b.signingKey(t, signing.PurposeCredentialSigning, 1), b.signingKey(t, signing.PurposeStatusSigning, 1)
	for _, k := range []*signing.LocalSigner{v1, s1} {
		_, _, err := g.RegisterKey(ctx, b.registration(t, l, g, k, nil))
		must(t, err)
		activate(t, g, k.KeyID())
	}
	v2 := b.signingKey(t, signing.PurposeCredentialSigning, 2)
	_, _, err := g.RegisterKey(ctx, b.registration(t, l, g, v2, v1))
	must(t, err)
	pending := b.registration(t, l, g, b.signingKey(t, signing.PurposeStatusSigning, 2), s1)

	must(t, g.Revoke(ctx, decision(b.id, "FRAUD_CONFIRMED")))
	for id, want := range map[string]signingkey.State{v1.KeyID(): signingkey.StateRevoked, s1.KeyID(): signingkey.StateRevoked, v2.KeyID(): signingkey.StateRejected} {
		k := e.key(t, l, id)
		if k.State != want || (want == signingkey.StateRevoked && k.RevocationReason != trust.RevocationInstitutionRevoked) {
			t.Errorf("key %s after the institution's revocation: %s (%s)", id, k.State, k.RevocationReason)
		}
	}
	if _, _, err := g.RegisterKey(ctx, pending); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("a revoked institution registered a key: %v", err)
	}
	if _, _, err := g.IssueKeyNonce(ctx, b.id, uuid.NewString()); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("a revoked institution was issued a nonce: %v", err)
	}
	e.agrees(t, l)
}

// A registration racing the institution's revocation either lands before it,
// and is revoked with the rest, or is refused: no key of a revoked
// institution is left open.
func TestARegistrationRacingTheRevocationLeavesNoOpenKey(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	for i := range 4 {
		b := activeBank(t, l, g, fmt.Sprintf("Racing Bank %d", i))
		reqs := make([]trust.KeyRegistrationRequest, 3)
		for j := range reqs {
			reqs[j] = b.registration(t, l, g, b.signingKey(t, signing.PurposeCredentialSigning, j+1), nil)
		}
		var wg sync.WaitGroup
		for _, req := range reqs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _, _ = g.RegisterKey(ctx, req)
			}()
		}
		var revokeErr error
		wg.Add(1)
		go func() {
			defer wg.Done()
			revokeErr = g.Revoke(ctx, decision(b.id, "FRAUD_CONFIRMED"))
		}()
		wg.Wait()
		must(t, revokeErr)
		var open int
		must(t, e.pool.QueryRow(ctx, `SELECT count(*) FROM signing_keys WHERE institution_id = $1 AND state NOT IN ('REJECTED','REVOKED')`, b.id).Scan(&open))
		if open != 0 {
			t.Fatalf("round %d: %d keys of a revoked institution are still open", i, open)
		}
	}
	e.agrees(t, l)
}

// A key registered after the revocation read the institution's keys, but
// before it locked them, is caught inside the unit; the revocation runs again
// and takes it too.
func TestAKeyRegisteredDuringTheRevocationIsTakenWithIt(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Late Bank")
	late := b.registration(t, l, g, b.signingKey(t, signing.PurposeCredentialSigning, 1), nil)
	defer trust.SetAfterKeysRead(func() {
		_, _, err := g.RegisterKey(ctx, late)
		must(t, err)
	})()
	must(t, g.Revoke(ctx, decision(b.id, "FRAUD_CONFIRMED")))
	if k := e.key(t, l, late.Record.KeyID); k.State != signingkey.StateRejected {
		t.Fatalf("the late key is %s", k.State)
	}
	e.agrees(t, l)
}

// Anyone replaying the log can tell a key the institution approved from one
// it did not: an entry whose signatures do not verify, or that breaks the
// lifecycle, makes the log fail to project.
func TestTheProjectionRefusesAForgedKeyEntry(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Honest Bank")
	v1 := b.signingKey(t, signing.PurposeCredentialSigning, 1)
	_, _, err := g.RegisterKey(ctx, b.registration(t, l, g, v1, nil))
	must(t, err)
	activate(t, g, v1.KeyID())
	v2 := b.signingKey(t, signing.PurposeCredentialSigning, 2)
	_, _, err = g.RegisterKey(ctx, b.registration(t, l, g, v2, v1))
	must(t, err)
	entries := e.entries(t, l)
	_, err = trust.Project(entries)
	must(t, err)

	next := func(typ trust.EntryType, body any) trust.Entry {
		raw, err := json.Marshal(body)
		must(t, err)
		return trust.Entry{RegistryID: l.RegistryID(), LogSeq: int64(len(entries) + 1), Type: typ, Body: raw}
	}

	// A rogue key: every signature right except the admin co-signature, which
	// the operator made with a key of its own.
	rogue := b.signingKey(t, signing.PurposeStatusSigning, 1)
	req := b.registration(t, l, g, rogue, nil)
	cosign, err := req.Record.Cosign(b.admin.KeyID())
	must(t, err)
	operatorSig, err := newSigner(t, "operator").Sign(cosign)
	must(t, err)
	pop, _ := req.Record.PoP()
	popSig, _ := rogue.Sign(pop)
	forged := trust.KeyRegisteredBody{Record: req.Record, PoPSignature: b64(popSig), AdminKeyID: b.admin.KeyID(),
		AdminSignature: b64(operatorSig), SubmittedBy: "prin_operator"}

	// A key registered, with every signature right, after its institution was
	// revoked.
	revoked := next(trust.EntryInstitutionStatusChanged, trust.InstitutionStatusChangedBody{
		InstitutionID: b.id.String(), From: "ACTIVE", To: "REVOKED", ReasonCode: "FRAUD_CONFIRMED", DecidedBy: gov})
	late := b.registration(t, l, g, b.signingKey(t, signing.PurposeStatusSigning, 5), nil)
	lateEntry := next(trust.EntryKeyRegistered, trust.KeyRegisteredBody{Record: late.Record, PoPSignature: b64(late.PoPSignature),
		AdminKeyID: b.admin.KeyID(), AdminSignature: b64(late.AdminSignature), SubmittedBy: "prin_bank-admin"})
	lateEntry.LogSeq++

	// Each forged log must be refused for its own reason, not for some other
	// fault in how the case was built.
	for _, tc := range []struct {
		name  string
		extra []trust.Entry
		why   string
	}{
		{"a key the admin key did not co-sign", []trust.Entry{next(trust.EntryKeyRegistered, forged)},
			"institution_admin co-signature does not verify"},
		{"a key registered after its institution's revocation", []trust.Entry{revoked, lateEntry},
			"registered while institution"},
		{"a successor activated while its predecessor is still ACTIVE", []trust.Entry{next(trust.EntryKeyActivated, trust.KeyDecisionBody{
			InstitutionID: b.id.String(), KeyID: v2.KeyID(), ReasonCode: "KEY_APPROVED", DecidedBy: gov})},
			"is still ACTIVE"},
		{"an institution revocation with no co-signature", []trust.Entry{next(trust.EntryKeyRevoked, trust.KeyRevokedBody{
			Record: trust.RevocationRecord{RegistryID: l.RegistryID(), InstitutionID: b.id.String(), KeyID: v1.KeyID(),
				RevocationReason: trust.RevocationSuperseded},
			InitiatedBy: trust.InitiatedByInstitution, AdminKeyID: b.admin.KeyID(), DecidedBy: "prin_operator"})},
			"revocation co-signature does not verify"},
		{"governance revoking for an institution not revoked", []trust.Entry{next(trust.EntryKeyRevoked, trust.KeyRevokedBody{
			Record: trust.RevocationRecord{RegistryID: l.RegistryID(), InstitutionID: b.id.String(), KeyID: v1.KeyID(),
				RevocationReason: trust.RevocationInstitutionRevoked},
			InitiatedBy: trust.InitiatedByGovernance, DecidedBy: gov})},
			"revoked by governance for reason INSTITUTION_REVOKED"},
		{"a retirement for no successor", []trust.Entry{next(trust.EntryKeyRetiring, trust.KeyRetirementBody{
			InstitutionID: b.id.String(), KeyID: v1.KeyID(), SuccessorKeyID: "nobody"})},
			"not a registered successor"},
	} {
		_, err := trust.Project(append(append([]trust.Entry(nil), entries...), tc.extra...))
		if err == nil || !strings.Contains(err.Error(), tc.why) {
			t.Errorf("%s: %v, want a refusal saying %q", tc.name, err, tc.why)
		}
	}
}

// A nonce is returned once. Only its hash is kept, so a retried command cannot
// be given it again — and is refused rather than handed a nonce never stored.
func TestANonceIsIssuedOnce(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Nonce Bank")
	cmd := uuid.NewString()
	first, _, err := g.IssueKeyNonce(ctx, b.id, cmd)
	must(t, err)
	if again, _, err := g.IssueKeyNonce(ctx, b.id, cmd); !fsm.IsCode(err, fsm.CodePreconditionFailed) || again != "" {
		t.Fatalf("the same command again: %q, %v", again, err)
	}
	var issued int
	must(t, e.pool.QueryRow(ctx, `SELECT count(*) FROM registry_nonces WHERE institution_id = $1 AND purpose = 'KEY_REGISTRATION'`, b.id).Scan(&issued))
	if issued != 1 || first == "" {
		t.Fatalf("%d nonces stored for one command", issued)
	}
}

// One key, one owner, one purpose: a public key or key id already in the
// registry — as an admin key or a signing key — is refused wherever it comes
// back, even from two registrations racing each other.
func TestKeyMaterialIsUniqueAcrossTheRegistry(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "First Bank")
	register := func(keyID string, pub ed25519.PublicKey) error {
		_, err := g.Register(ctx, trust.RegisterRequest{LegalEntityRef: "LEI-U-" + uuid.NewString()[:8], DisplayName: "Second Bank",
			Environment: "dev", AdminKeyID: keyID, AdminPublicKey: pub, Principal: gov, CommandID: uuid.NewString()})
		return err
	}
	fresh := newBank(t, uuid.New()).admin
	if err := register(fresh.KeyID(), b.admin.PublicKey()); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Errorf("another institution's admin public key: %v", err)
	}
	if err := register(b.admin.KeyID(), fresh.PublicKey()); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Errorf("another institution's admin key id: %v", err)
	}
	v1 := b.signingKey(t, signing.PurposeCredentialSigning, 1)
	_, _, err := g.RegisterKey(ctx, b.registration(t, l, g, v1, nil))
	must(t, err)
	if err := register(fresh.KeyID(), v1.PublicKey()); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Errorf("a signing key's public key as an admin key: %v", err)
	}
	if err := register(v1.KeyID(), fresh.PublicKey()); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Errorf("a signing key's id as an admin key id: %v", err)
	}
	other := activeBank(t, l, g, "Third Bank")
	clash := other.registration(t, l, g, other.signingKey(t, signing.PurposeStatusSigning, 1), nil)
	clash.Record.KeyID = b.admin.KeyID()
	if _, _, err := g.RegisterKey(ctx, other.signed(t, clash.Record, other.signingKey(t, signing.PurposeStatusSigning, 1), nil)); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Errorf("a signing key under another institution's admin key id: %v", err)
	}

	// Two registrations of one admin key, racing: exactly one lands.
	contested := newBank(t, uuid.New()).admin
	errs := make(chan error, 4)
	for range 4 {
		go func() { errs <- register(contested.KeyID(), contested.PublicKey()) }()
	}
	var landed int
	for range 4 {
		if err := <-errs; err == nil {
			landed++
		} else if !fsm.IsCode(err, fsm.CodePreconditionFailed) {
			t.Errorf("a losing registration: %v", err)
		}
	}
	if landed != 1 {
		t.Fatalf("%d registrations of one admin key landed", landed)
	}

	// The same key id with different public keys: no index holds key ids, so
	// only checking under the registry head lock keeps them apart. The gap
	// between check and insert is widened to make the race certain.
	defer trust.SetAfterKeyMaterialChecked(func() { time.Sleep(100 * time.Millisecond) })()
	sharedID := "shared-" + uuid.NewString()[:8] + ".institution_admin.v1"
	for range 4 {
		go func() { errs <- register(sharedID, newBank(t, uuid.New()).admin.PublicKey()) }()
	}
	landed = 0
	for range 4 {
		if err := <-errs; err == nil {
			landed++
		} else if !fsm.IsCode(err, fsm.CodePreconditionFailed) {
			t.Errorf("a losing registration: %v", err)
		}
	}
	if landed != 1 {
		t.Fatalf("%d registrations under one admin key id landed", landed)
	}
	e.agrees(t, l)
}

// A key no one should be able to register — the identity point, under which
// one forged signature verifies for every message — is refused, although its
// forged proof of possession would verify.
func TestAWeakKeyIsRefusedThoughItsForgedProofVerifies(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Weak-Key Bank")
	identity := make([]byte, 32)
	identity[0] = 1
	forged := make([]byte, ed25519.SignatureSize)
	copy(forged, identity)

	req := b.registration(t, l, g, b.signingKey(t, signing.PurposeCredentialSigning, 1), nil)
	req.Record.PublicKey = base64.RawURLEncoding.EncodeToString(identity)
	pop, err := req.Record.PoP()
	must(t, err)
	if !ed25519.Verify(identity, pop, forged) {
		t.Fatal("the forged proof does not verify; the premise of this test has changed")
	}
	req = b.signed(t, req.Record, b.signingKey(t, signing.PurposeCredentialSigning, 1), nil)
	req.PoPSignature = forged
	if _, _, err := g.RegisterKey(ctx, req); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("an identity-point signing key: %v", err)
	}
	_, err = g.Register(ctx, trust.RegisterRequest{LegalEntityRef: "LEI-W-" + uuid.NewString()[:8], DisplayName: "Weak",
		Environment: "dev", AdminKeyID: "weak.institution_admin.v1", AdminPublicKey: identity, Principal: gov, CommandID: uuid.NewString()})
	if !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("an identity-point admin key: %v", err)
	}
	// The projection refuses a log that holds one, however it got there.
	entries := e.entries(t, l)
	body := trust.InstitutionRegisteredBody{InstitutionID: uuid.NewString(), LegalEntityRef: "LEI-X", DisplayName: "X", Environment: "dev",
		AdminKeyID: "x.institution_admin.v1", AdminPublicKey: base64.RawURLEncoding.EncodeToString(identity), DecidedBy: gov}
	raw, err := json.Marshal(body)
	must(t, err)
	if _, err := trust.Project(append(entries, trust.Entry{RegistryID: l.RegistryID(), LogSeq: int64(len(entries) + 1),
		Type: trust.EntryInstitutionRegistered, Body: raw})); err == nil || !strings.Contains(err.Error(), "admin key") {
		t.Fatalf("a log with an identity-point admin key: %v", err)
	}
	reused := body
	reused.InstitutionID, reused.AdminKeyID, reused.AdminPublicKey = uuid.NewString(), "y.institution_admin.v1", base64.RawURLEncoding.EncodeToString(b.admin.PublicKey())
	raw, err = json.Marshal(reused)
	must(t, err)
	if _, err := trust.Project(append(entries, trust.Entry{RegistryID: l.RegistryID(), LogSeq: int64(len(entries) + 1),
		Type: trust.EntryInstitutionRegistered, Body: raw})); err == nil || !strings.Contains(err.Error(), "reuses the public key") {
		t.Fatalf("a log reusing an admin key: %v", err)
	}
}

// Rejecting an institution rejects the keys it registered while it was being
// verified: none of them could ever be activated.
func TestRejectingAnInstitutionRejectsItsPendingKeys(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	reg, b := register(t, g, "Rejected Bank")
	must(t, g.SubmitAdminProof(ctx, trust.AdminProofRequest{InstitutionID: reg.InstitutionID, Nonce: reg.Nonce,
		Signature: b.prove(t, l.RegistryID(), reg.Nonce), Principal: gov, CommandID: uuid.NewString()}))
	pending := b.signingKey(t, signing.PurposeCredentialSigning, 1)
	_, _, err := g.RegisterKey(ctx, b.registration(t, l, g, pending, nil))
	must(t, err)
	must(t, g.Reject(ctx, decision(reg.InstitutionID, "DUE_DILIGENCE_FAILED")))
	if k := e.key(t, l, pending.KeyID()); k.State != signingkey.StateRejected {
		t.Fatalf("a rejected institution's pending key is %s", k.State)
	}
	e.agrees(t, l)
}

// §26.2: an institution replaces its admin key with the old key's consent —
// its co-signature — and governance's approval. From activation on, only the
// new key co-signs for the institution; the key it co-signs with cannot be
// revoked out from under it.
func TestAnAdminKeyIsRotatedWithTheOldKeysConsent(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Rotating Admin Bank")
	old := b.admin
	next := key(t, b.id.String()+".institution_admin.v2", signing.PurposeInstitutionAdmin)
	must(t, b.agent.Reload([]agent.Key{old, next}))

	refused := func(name string, req trust.KeyRegistrationRequest, reason string) {
		t.Helper()
		_, _, err := g.RegisterKey(ctx, req)
		var fe *fsm.Error
		if !errors.As(err, &fe) || fe.Reason != reason {
			t.Errorf("%s: %v, want %s", name, err, reason)
		}
	}
	unnamed := b.registration(t, l, g, next, nil)
	refused("a new admin key replacing nothing", unnamed, trust.ReasonSuccessionMismatch)
	rec := b.registration(t, l, g, next, nil).Record
	rec.PreviousKeyID = old.KeyID()
	byItself := b.signed(t, rec, next, nil)
	cosign, err := rec.Cosign(old.KeyID())
	must(t, err)
	byItself.AdminSignature, err = next.Sign(cosign)
	must(t, err)
	refused("a new admin key co-signing for itself", byItself, trust.ReasonCosignInvalid)
	withContinuity := b.signed(t, rec, next, nil)
	cont, err := rec.Continuity()
	must(t, err)
	withContinuity.ContinuitySignature, err = old.Sign(cont)
	must(t, err)
	refused("an admin key with a continuity signature", withContinuity, trust.ReasonContinuityInvalid)

	_, _, err = g.RegisterKey(ctx, b.signed(t, rec, next, nil))
	must(t, err)
	if v := e.institutionRow(t, b.id); v.AdminKeyID != old.KeyID() {
		t.Fatalf("the admin key changed on registration, before approval: %s", v.AdminKeyID)
	}
	activate(t, g, next.KeyID())
	if v := e.institutionRow(t, b.id); v.AdminKeyID != next.KeyID() || !v.AdminPublicKey.Equal(next.PublicKey()) {
		t.Fatalf("after activation the institution's admin key is %s", v.AdminKeyID)
	}

	// The old key no longer co-signs for the institution; the new one does.
	v1 := b.signingKey(t, signing.PurposeCredentialSigning, 1)
	stale := b.registration(t, l, g, v1, nil)
	staleCosign, err := stale.Record.Cosign(old.KeyID())
	must(t, err)
	stale.AdminSignature, err = old.Sign(staleCosign)
	must(t, err)
	refused("a registration co-signed by the replaced admin key", stale, trust.ReasonCosignInvalid)
	b.admin = next
	_, _, err = g.RegisterKey(ctx, b.registration(t, l, g, v1, nil))
	must(t, err)

	// The current admin key is replaced, never revoked.
	current := trust.RevocationRecord{RegistryID: l.RegistryID(), InstitutionID: b.id.String(), KeyID: next.KeyID(),
		RevocationReason: trust.RevocationAdministrative}
	signed, err := current.Cosign(next.KeyID())
	must(t, err)
	err = g.RevokeKey(ctx, trust.KeyRevocationRequest{Record: current, AdminSignature: b.cosign(t, signed), InstitutionID: b.id,
		Principal: "prin_bank-admin", CommandID: uuid.NewString()})
	if !fsm.IsCode(err, fsm.CodePreconditionFailed) || !strings.Contains(err.Error(), trust.ReasonKeyIsCurrentAdmin) {
		t.Fatalf("revoking the current admin key: %v", err)
	}
	err = g.DeclareKeyCompromise(ctx, trust.KeyCompromiseRequest{KeyID: next.KeyID(), CompromisedSinceLogSeq: e.key(t, l, next.KeyID()).RegisteredLogSeq,
		Principal: gov, CommandID: uuid.NewString()})
	if !strings.Contains(fmt.Sprint(err), trust.ReasonKeyIsCurrentAdmin) {
		t.Fatalf("declaring the current admin key compromised: %v", err)
	}

	// A second rotation retires the first rotated-in key, which may then go.
	third := key(t, b.id.String()+".institution_admin.v3", signing.PurposeInstitutionAdmin)
	must(t, b.agent.Reload([]agent.Key{old, next, third}))
	rec3 := b.registration(t, l, g, third, nil).Record
	rec3.PreviousKeyID = next.KeyID()
	_, _, err = g.RegisterKey(ctx, b.signed(t, rec3, third, nil))
	must(t, err)
	activate(t, g, third.KeyID())
	if k := e.key(t, l, next.KeyID()); k.State != signingkey.StateRetiring || k.SuccessorKeyID != third.KeyID() {
		t.Fatalf("the replaced admin key is %s (successor %q)", k.State, k.SuccessorKeyID)
	}
	b.admin = third
	retired := trust.RevocationRecord{RegistryID: l.RegistryID(), InstitutionID: b.id.String(), KeyID: next.KeyID(),
		RevocationReason: trust.RevocationSuperseded}
	signed, err = retired.Cosign(third.KeyID())
	must(t, err)
	must(t, g.RevokeKey(ctx, trust.KeyRevocationRequest{Record: retired, AdminSignature: b.cosign(t, signed), InstitutionID: b.id,
		Principal: "prin_bank-admin", CommandID: uuid.NewString()}))

	p := e.agrees(t, l)
	if got := p.Institutions[b.id]; got.AdminKeyID != third.KeyID() || !got.AdminPublicKey.Equal(third.PublicKey()) {
		t.Fatalf("the log says the admin key is %s", got.AdminKeyID)
	}
}

// §21.4 step 5: a key replacing one that worked, with no continuity signature,
// is on the emergency path. The registry records that itself, and its
// activation waits the rotation delay — zero in Phase 1, modelled here.
func TestTheEmergencyPathIsRecordedAndItsDelayModelled(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Emergency Bank")
	v1 := b.signingKey(t, signing.PurposeCredentialSigning, 1)
	_, _, err := g.RegisterKey(ctx, b.registration(t, l, g, v1, nil))
	must(t, err)
	activate(t, g, v1.KeyID())
	if e.key(t, l, v1.KeyID()).EmergencyPath {
		t.Fatal("an institution's first key is on the emergency path")
	}
	must(t, g.DeclareKeyCompromise(ctx, trust.KeyCompromiseRequest{KeyID: v1.KeyID(), CompromisedSinceLogSeq: e.key(t, l, v1.KeyID()).RegisteredLogSeq,
		Principal: gov, CommandID: uuid.NewString()}))
	v2 := b.signingKey(t, signing.PurposeCredentialSigning, 2)
	lineage := b.registration(t, l, g, v2, nil).Record
	lineage.PreviousKeyID = v1.KeyID()
	_, _, err = g.RegisterKey(ctx, b.signed(t, lineage, v2, nil))
	must(t, err)
	if k := e.key(t, l, v2.KeyID()); !k.EmergencyPath || k.PreviousKeyID != v1.KeyID() {
		t.Fatalf("the replacement of a compromised key: emergency %v, previous %q", k.EmergencyPath, k.PreviousKeyID)
	}

	err = g.ActivateKey(ctx, trust.KeyDecisionRequest{KeyID: v2.KeyID(), Principal: gov, CommandID: uuid.NewString()})
	if !strings.Contains(fmt.Sprint(err), trust.ReasonRotationDelay) {
		t.Fatalf("activating inside the delay: %v", err)
	}
	e.append(t, l, int(trust.DefaultEmergencyRotationDelay))
	activate(t, g, v2.KeyID())

	// A log that hides the emergency path does not project.
	entries := e.entries(t, l)
	forgedOne := false
	for i, entry := range entries {
		if entry.Type != trust.EntryKeyRegistered || !strings.Contains(string(entry.Body), v2.KeyID()) {
			continue
		}
		forgedOne = true
		var body trust.KeyRegisteredBody
		must(t, json.Unmarshal(entry.Body, &body))
		body.EmergencyPath = false
		raw, err := json.Marshal(body)
		must(t, err)
		forged := append([]trust.Entry(nil), entries[:i]...)
		entry.Body = raw
		if _, err := trust.Project(append(forged, entry)); err == nil || !strings.Contains(err.Error(), "emergency_path") {
			t.Fatalf("a log hiding the emergency path: %v", err)
		}
	}
	if !forgedOne {
		t.Fatal("no registration of the replacement key to forge")
	}
	e.agrees(t, l)
}

// P2.9: the delay a key was registered under travels with it.
//
// Lowering the configured delay must not release a key that is already waiting,
// and a replay must be able to check an activation without being told what the
// platform's setting happened to be. Both follow from the registration entry
// carrying the number rather than the platform keeping it.
func TestTheDelayIsTheOneTheKeyWasRegisteredUnder(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Impatient Bank")

	v1 := b.signingKey(t, signing.PurposeCredentialSigning, 1)
	_, _, err := g.RegisterKey(ctx, b.registration(t, l, g, v1, nil))
	must(t, err)
	activate(t, g, v1.KeyID())
	must(t, g.DeclareKeyCompromise(ctx, trust.KeyCompromiseRequest{KeyID: v1.KeyID(),
		CompromisedSinceLogSeq: e.key(t, l, v1.KeyID()).RegisteredLogSeq,
		Principal:              gov, CommandID: uuid.NewString()}))

	v2 := b.signingKey(t, signing.PurposeCredentialSigning, 2)
	lineage := b.registration(t, l, g, v2, nil).Record
	lineage.PreviousKeyID = v1.KeyID()
	_, _, err = g.RegisterKey(ctx, b.signed(t, lineage, v2, nil))
	must(t, err)

	k := e.key(t, l, v2.KeyID())
	if !k.EmergencyPath || k.EmergencyDelay != trust.DefaultEmergencyRotationDelay {
		t.Fatalf("the registration recorded emergency %v delay %d", k.EmergencyPath, k.EmergencyDelay)
	}

	// A governance that has since been configured to wait for nothing.
	impatient, err := trust.NewGovernance(l)
	must(t, err)
	impatient = impatient.WithEmergencyRotationDelay(0)
	err = impatient.ActivateKey(ctx, trust.KeyDecisionRequest{KeyID: v2.KeyID(), Principal: gov, CommandID: uuid.NewString()})
	if !strings.Contains(fmt.Sprint(err), trust.ReasonRotationDelay) {
		t.Fatalf("lowering the setting released a key that was already waiting: %v", err)
	}

	// And once the log has moved on, the same key activates.
	e.append(t, l, int(trust.DefaultEmergencyRotationDelay))
	activate(t, g, v2.KeyID())
	if got := e.key(t, l, v2.KeyID()).State; got != signingkey.StateActive {
		t.Fatalf("after its delay the key is %s", got)
	}
}
