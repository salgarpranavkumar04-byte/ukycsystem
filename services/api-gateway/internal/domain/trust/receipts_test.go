package trust_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
)

// issuer is an ACTIVE bank with an ACTIVE credential_signing key, in a
// registry whose trust_log key the root has certified.
type issuer struct {
	log      *trust.Log
	gov      *trust.Governance
	receipts *trust.Receipts
	trustLog *signing.LocalSigner
	bank     *bank
	key      *signing.LocalSigner
}

func (e *env) issuer(t *testing.T) *issuer {
	t.Helper()
	ctx := context.Background()
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Issuer Bank")
	k := b.signingKey(t, signing.PurposeCredentialSigning, 1)
	_, _, err := g.RegisterKey(ctx, b.registration(t, l, g, k, nil))
	must(t, err)
	activate(t, g, k.KeyID())
	tl := key(t, "platform/trust_log/v1", signing.PurposeTrustLog)
	_, err = l.Append(ctx, trust.EntryRootCertification, e.certify(t, l.RegistryID(), tl))
	must(t, err)
	r, err := trust.NewReceipts(l, tl)
	must(t, err)
	return &issuer{log: l, gov: g, receipts: r, trustLog: tl, bank: b, key: k}
}

func payload(env string) portable.Payload {
	now := time.Now().UTC()
	return portable.Payload{
		Schema: portable.Schema, CredentialID: uuid.NewString(), CredentialLineageID: uuid.NewString(), Environment: env,
		IssuedAt: now.Format(time.RFC3339), ValidFrom: now.Format(time.RFC3339), ValidUntil: now.AddDate(1, 0, 0).Format(time.RFC3339),
		EvidenceBasis: portable.BasisDirect,
		Assurance: portable.Assurance{OverallLevel: portable.AL2, Claims: []portable.ClaimAssurance{{
			Name: "legal_name", Level: portable.AL2, Methods: []string{"OVD_SIGNED_SOURCE"}, VerifiedAt: now.Format(time.RFC3339),
			Commitment: b64(make([]byte, 32)),
		}}},
		VerificationSummary: portable.VerificationSummary{Document: portable.DocumentSummary{Result: "PASS", OVDTypes: []string{}, ProviderClasses: []string{}}},
		Provenance: portable.Provenance{CredentialSchemaVersion: portable.SchemaVersion, PolicyVersion: "p", ScoringEngineVersion: "s",
			FeatureSchemaVersion: "f", ThresholdsVersion: "t", ModelVersions: []string{}},
		DocumentCommitments: []string{}, EvidenceCommitments: []string{},
		Status: portable.StatusRef{ListID: "sl-1", Index: 7},
	}
}

// credential signs a payload under a header naming issuer and key, with
// signer's private key — which a test may make a different key.
func credential(t *testing.T, issuerID, keyID string, signer *signing.LocalSigner, p any) (signed, sig []byte) {
	t.Helper()
	signed, err := signing.Build(signing.CtxCredential,
		signing.Header{Typ: portable.HeaderType, IssuerInstitutionID: issuerID, KeyID: keyID, Alg: signing.Ed25519}, p)
	must(t, err)
	sig, err = signer.Sign(signed)
	must(t, err)
	return signed, sig
}

func refusedWith(t *testing.T, err error, reason string) {
	t.Helper()
	var fe *fsm.Error
	if !errors.As(err, &fe) || fe.Reason != reason {
		t.Fatalf("got %v, want a refusal %s", err, reason)
	}
}

// 04 §14.5 step 5: the registry logs a validly signed credential as a digest
// and returns a receipt, signed by the root-certified trust_log key, naming
// the position. Logging it again returns the same receipt; the log projects.
func TestACredentialIsLoggedAndReceipted(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	is := e.issuer(t)
	signed, sig := credential(t, is.bank.id.String(), is.key.KeyID(), is.key, payload("dev"))

	rec, err := is.receipts.LogCredential(ctx, signed, sig)
	must(t, err)
	if _, err := signing.Verify(signing.Key{KeyID: is.trustLog.KeyID(), Purpose: signing.PurposeTrustLog, Algorithm: signing.Ed25519,
		Public: is.trustLog.PublicKey()}, signing.CtxIssuanceReceipt, rec.SignedBytes, rec.Signature); err != nil {
		t.Fatalf("the receipt does not verify under the trust_log key: %v", err)
	}
	sum := sha256.Sum256(signed)
	p := rec.Payload
	if p.RegistryID != is.log.RegistryID() || p.CredentialDigest != b64(sum[:]) || p.IssuerInstitutionID != is.bank.id.String() ||
		p.KeyID != is.key.KeyID() || rec.KeyID != is.trustLog.KeyID() {
		t.Fatalf("receipt %+v", p)
	}
	entries := e.entries(t, is.log)
	logged := entries[p.LogSeq-1]
	if logged.Type != trust.EntryCredentialLogged {
		t.Fatalf("receipt position %d holds a %s entry", p.LogSeq, logged.Type)
	}
	var body map[string]any
	must(t, json.Unmarshal(logged.Body, &body))
	if len(body) != 4 || body["credential_digest"] != p.CredentialDigest || body["key_id"] != is.key.KeyID() {
		t.Fatalf("the entry holds more, or other, than a digest and who signed it: %v", body)
	}
	if _, ok := e.keys(t, is.log, entries).Key(is.trustLog.KeyID(), signing.PurposeTrustLog, p.LogSeq); !ok {
		t.Fatal("the receipt's key is not root-certified at its position")
	}

	again, err := is.receipts.LogCredential(ctx, signed, sig)
	must(t, err)
	if !bytes.Equal(again.SignedBytes, rec.SignedBytes) || len(e.entries(t, is.log)) != len(entries) {
		t.Fatal("logging the same credential again did not return its receipt")
	}
	e.agrees(t, is.log)
	stored, err := trust.StoredReceipts(ctx, e.pool, is.log.RegistryID())
	must(t, err)
	if len(stored) != 1 || stored[0].LogSeq != p.LogSeq {
		t.Fatalf("stored receipts %+v", stored)
	}
}

// The registry refuses anything but a well-formed credential, validly signed
// by its issuer's ACTIVE credential_signing key, in the key's environment, for
// an issuer that may issue — and a refusal leaves the log as it was.
func TestTheRegistryLogsOnlyValidlySignedCredentials(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	is := e.issuer(t)
	id, kid := is.bank.id.String(), is.key.KeyID()
	other := activeBank(t, is.log, is.gov, "Other Bank")
	otherKey := other.signingKey(t, signing.PurposeCredentialSigning, 1)
	_, _, err := is.gov.RegisterKey(ctx, other.registration(t, is.log, is.gov, otherKey, nil))
	must(t, err)
	activate(t, is.gov, otherKey.KeyID())
	status := is.bank.signingKey(t, signing.PurposeStatusSigning, 1)
	_, _, err = is.gov.RegisterKey(ctx, is.bank.registration(t, is.log, is.gov, status, nil))
	must(t, err)
	activate(t, is.gov, status.KeyID())
	pending := is.bank.signingKey(t, signing.PurposeCredentialSigning, 2)
	_, _, err = is.gov.RegisterKey(ctx, is.bank.registration(t, is.log, is.gov, pending, is.key))
	must(t, err)
	before := e.entryCount(t, is.log)

	withScore := map[string]any{}
	raw, _ := json.Marshal(payload("dev"))
	must(t, json.Unmarshal(raw, &withScore))
	withScore["score"] = 712
	good, goodSig := credential(t, id, kid, is.key, payload("dev"))
	flipped := bytes.Clone(goodSig)
	flipped[0] ^= 1
	statusCtx, err := signing.Build(signing.CtxStatusList, signing.Header{Typ: portable.HeaderType, IssuerInstitutionID: id, KeyID: kid, Alg: signing.Ed25519}, payload("dev"))
	must(t, err)
	statusCtxSig, _ := is.key.Sign(statusCtx)

	for name, tc := range map[string]struct {
		make   func() ([]byte, []byte)
		reason string
	}{
		"bytes not in canonical form": {func() ([]byte, []byte) { return append([]byte(" "), good...), goodSig }, trust.ReasonCredentialMalformed},
		"another context":             {func() ([]byte, []byte) { return statusCtx, statusCtxSig }, trust.ReasonCredentialMalformed},
		"an issuer that is no id":     {func() ([]byte, []byte) { return credential(t, "bank-a", kid, is.key, payload("dev")) }, trust.ReasonCredentialMalformed},
		"a field the schema lacks":    {func() ([]byte, []byte) { return credential(t, id, kid, is.key, withScore) }, trust.ReasonCredentialMalformed},
		"a key not in the registry":   {func() ([]byte, []byte) { return credential(t, id, id+".credential_signing.v9", is.key, payload("dev")) }, trust.ReasonKeyUnknown},
		"another bank's key":          {func() ([]byte, []byte) { return credential(t, id, otherKey.KeyID(), otherKey, payload("dev")) }, trust.ReasonKeyWrongPurpose},
		"a status_signing key":        {func() ([]byte, []byte) { return credential(t, id, status.KeyID(), status, payload("dev")) }, trust.ReasonKeyWrongPurpose},
		"an altered signature":        {func() ([]byte, []byte) { return good, flipped }, trust.ReasonSignatureInvalid},
		"a signature by another key":  {func() ([]byte, []byte) { return credential(t, id, kid, otherKey, payload("dev")) }, trust.ReasonSignatureInvalid},
		"a key not yet active":        {func() ([]byte, []byte) { return credential(t, id, pending.KeyID(), pending, payload("dev")) }, trust.ReasonKeyNotActive},
		"another environment":         {func() ([]byte, []byte) { return credential(t, id, kid, is.key, payload("prod")) }, trust.ReasonKeyEnvMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			signed, sig := tc.make()
			_, err := is.receipts.LogCredential(ctx, signed, sig)
			refusedWith(t, err, tc.reason)
		})
	}
	if n := e.entryCount(t, is.log); n != before {
		t.Fatalf("refused credentials added %d entries", n-before)
	}

	// A credential logged before the key is revoked keeps its receipt; a new
	// one under the revoked key is refused, as is any from a suspended issuer.
	earlier, earlierSig := credential(t, id, kid, is.key, payload("dev"))
	first, err := is.receipts.LogCredential(ctx, earlier, earlierSig)
	must(t, err)
	must(t, is.gov.DeclareKeyCompromise(ctx, trust.KeyCompromiseRequest{KeyID: kid, CompromisedSinceLogSeq: first.Payload.LogSeq,
		Principal: gov, CommandID: uuid.NewString()}))
	replay, err := is.receipts.LogCredential(ctx, earlier, earlierSig)
	must(t, err)
	if replay.Payload.LogSeq != first.Payload.LogSeq {
		t.Fatalf("a replay after revocation moved the receipt from %d to %d", first.Payload.LogSeq, replay.Payload.LogSeq)
	}
	later, laterSig := credential(t, id, kid, is.key, payload("dev"))
	_, err = is.receipts.LogCredential(ctx, later, laterSig)
	refusedWith(t, err, trust.ReasonKeyNotActive)

	must(t, is.gov.Suspend(ctx, decision(other.id, "SUPERVISORY_HOLD")))
	o, oSig := credential(t, other.id.String(), otherKey.KeyID(), otherKey, payload("dev"))
	_, err = is.receipts.LogCredential(ctx, o, oSig)
	refusedWith(t, err, trust.ReasonIssuerNotTrusted)
	e.agrees(t, is.log)
}

// A key past its declared validity signs nothing new, even before the sweep
// has moved it to RETIRING.
func TestAnExpiredKeyGetsNoReceipt(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	is := e.issuer(t)
	_, err := e.owner.Exec(ctx, `UPDATE signing_keys SET valid_until = now() - interval '1 second' WHERE registry_id = $1 AND key_id = $2`,
		is.log.RegistryID(), is.key.KeyID())
	must(t, err)
	signed, sig := credential(t, is.bank.id.String(), is.key.KeyID(), is.key, payload("dev"))
	_, err = is.receipts.LogCredential(ctx, signed, sig)
	refusedWith(t, err, trust.ReasonKeyNotActive)
}

// A receipt is signed only while the root certifies the trust_log key: with no
// certification, nothing is logged at all.
func TestAReceiptNeedsACertifiedTrustLogKey(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l, g := e.governance(t)
	b := activeBank(t, l, g, "Uncertified")
	k := b.signingKey(t, signing.PurposeCredentialSigning, 1)
	_, _, err := g.RegisterKey(ctx, b.registration(t, l, g, k, nil))
	must(t, err)
	activate(t, g, k.KeyID())
	r, err := trust.NewReceipts(l, key(t, "platform/trust_log/v1", signing.PurposeTrustLog))
	must(t, err)
	before := e.entryCount(t, l)
	signed, sig := credential(t, b.id.String(), k.KeyID(), k, payload("dev"))
	if _, err := r.LogCredential(ctx, signed, sig); err == nil {
		t.Fatal("a receipt was signed by an uncertified trust_log key")
	}
	if e.entryCount(t, l) != before {
		t.Fatal("the credential was logged without a receipt")
	}
	if _, err := trust.NewReceipts(l, e.signer); err == nil {
		t.Fatal("receipts accepted a registry_ops signer")
	}
}

// Two requests to log one credential at once produce one entry and one receipt.
func TestConcurrentLoggingOfOneCredentialLogsItOnce(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	is := e.issuer(t)
	signed, sig := credential(t, is.bank.id.String(), is.key.KeyID(), is.key, payload("dev"))
	before := e.entryCount(t, is.log)
	var (
		wg   sync.WaitGroup
		seqs [4]int64
		errs [4]error
	)
	for i := range seqs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec, err := is.receipts.LogCredential(ctx, signed, sig)
			seqs[i], errs[i] = rec.Payload.LogSeq, err
		}()
	}
	wg.Wait()
	for i := range seqs {
		if errs[i] != nil || seqs[i] != seqs[0] {
			t.Fatalf("request %d: log_seq %d, %v (first %d)", i, seqs[i], errs[i], seqs[0])
		}
	}
	if n := e.entryCount(t, is.log); n != before+1 {
		t.Fatalf("%d entries for one credential", n-before)
	}
}

// A log that says a credential was logged under a key or by an issuer that
// could not issue at that position does not project, and neither does one
// that logs a credential twice.
func TestTheProjectionRefusesAForgedCredentialEntry(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	is := e.issuer(t)
	pending := is.bank.signingKey(t, signing.PurposeCredentialSigning, 2)
	_, _, err := is.gov.RegisterKey(ctx, is.bank.registration(t, is.log, is.gov, pending, is.key))
	must(t, err)
	signed, sig := credential(t, is.bank.id.String(), is.key.KeyID(), is.key, payload("dev"))
	_, err = is.receipts.LogCredential(ctx, signed, sig)
	must(t, err)
	entries := e.entries(t, is.log)
	if _, err := trust.Project(entries); err != nil {
		t.Fatalf("the true log: %v", err)
	}
	logged := entries[len(entries)-1]
	forge := func(edit func(b *trust.CredentialLoggedBody)) []trust.Entry {
		var b trust.CredentialLoggedBody
		must(t, json.Unmarshal(logged.Body, &b))
		edit(&b)
		raw, err := json.Marshal(b)
		must(t, err)
		f := logged
		f.LogSeq, f.Body = logged.LogSeq+1, raw
		return append(append([]trust.Entry{}, entries...), f)
	}
	for name, forged := range map[string][]trust.Entry{
		"the same digest twice": forge(func(*trust.CredentialLoggedBody) {}),
		"an unknown key":        forge(func(b *trust.CredentialLoggedBody) { b.CredentialDigest, b.KeyID = b64(make([]byte, 32)), "k.v9" }),
		"a key not yet active": forge(func(b *trust.CredentialLoggedBody) {
			b.CredentialDigest, b.KeyID = b64(make([]byte, 32)), pending.KeyID()
		}),
		"another issuer": forge(func(b *trust.CredentialLoggedBody) {
			b.CredentialDigest, b.IssuerInstitutionID = b64(make([]byte, 32)), uuid.NewString()
		}),
		"a short digest": forge(func(b *trust.CredentialLoggedBody) { b.CredentialDigest = b64(make([]byte, 20)) }),
		"another schema": forge(func(b *trust.CredentialLoggedBody) {
			b.CredentialDigest, b.CredentialSchemaVersion = b64(make([]byte, 32)), "99"
		}),
	} {
		if _, err := trust.Project(forged); err == nil {
			t.Errorf("%s projected", name)
		}
	}
}

// The database keeps a receipt only beside the CREDENTIAL_LOGGED entry for its
// digest, once, and never changes it.
func TestTheDatabaseKeepsReceiptsBesideTheirEntries(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	is := e.issuer(t)
	signed, sig := credential(t, is.bank.id.String(), is.key.KeyID(), is.key, payload("dev"))
	rec, err := is.receipts.LogCredential(ctx, signed, sig)
	must(t, err)
	reg := is.log.RegistryID()
	insert := func(seq int64, digest []byte) error {
		return execErr(e.pool, `INSERT INTO registry_receipts (registry_id, log_seq, credential_digest, signed_bytes, signature, signer_key_id)
			VALUES ($1,$2,$3,'\x00',$4,'k')`, reg, seq, digest, make([]byte, 64))
	}
	sum := sha256.Sum256(signed)
	// An entry logging another digest, with no receipt yet.
	another := sha256.Sum256([]byte(uuid.NewString()))
	bare, err := is.log.Append(ctx, trust.EntryCredentialLogged, trust.CredentialLoggedBody{CredentialDigest: b64(another[:]),
		IssuerInstitutionID: is.bank.id.String(), KeyID: is.key.KeyID(), CredentialSchemaVersion: portable.SchemaVersion})
	must(t, err)
	// Another kind of entry that happens to carry the field.
	lookalike := sha256.Sum256([]byte(uuid.NewString()))
	other, err := is.log.Append(ctx, trust.EntryStatusListPublished, map[string]string{"credential_digest": b64(lookalike[:])})
	must(t, err)
	for name, tc := range map[string]struct {
		err        error
		constraint string
	}{
		"a receipt for a root certification":  {insert(1, another[:]), "registry_receipts_of_logged_credentials"},
		"a receipt for another kind of entry": {insert(other.LogSeq, lookalike[:]), "registry_receipts_of_logged_credentials"},
		"a receipt for a digest not logged":   {insert(bare.LogSeq, make([]byte, 32)), "registry_receipts_of_logged_credentials"},
		"another entry's digest":              {insert(bare.LogSeq, sum[:]), "registry_receipts_of_logged_credentials"},
		"a second receipt for one entry":      {insert(rec.Payload.LogSeq, sum[:]), "registry_receipts_pkey"},
	} {
		var pgErr *pgconn.PgError
		if !errors.As(tc.err, &pgErr) || pgErr.ConstraintName != tc.constraint {
			t.Errorf("%s: %v, want %s", name, tc.err, tc.constraint)
		}
	}
	must(t, insert(bare.LogSeq, another[:]))
	if err := execErr(e.pool, `UPDATE registry_receipts SET signer_key_id = 'x' WHERE registry_id = $1 AND log_seq = $2`, reg, rec.Payload.LogSeq); err == nil {
		t.Error("a receipt was rewritten")
	}
}
