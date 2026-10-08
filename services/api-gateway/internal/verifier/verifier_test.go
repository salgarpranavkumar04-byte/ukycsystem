package verifier_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/portable"
	"ukyc/services/api-gateway/internal/snapshot"
	"ukyc/services/api-gateway/internal/verifier"
)

// The verifier's tests build their world from nothing but keys and bytes: a
// registry chain, a signed checkpoint, a bank's credential and its receipt,
// a status list. The verifier may import nothing of the domain, and neither
// may its tests.

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v", err)
	}
}

func key(t *testing.T, id string, purpose signing.Purpose) *signing.LocalSigner {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	k, err := signing.NewLocalSigner(id, purpose, priv)
	must(t, err)
	return k
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

type world struct {
	t                           *testing.T
	registry, issuer            string
	ops, trustLog, cred, status *signing.LocalSigner
	links                       []snapshot.Link
	now                         time.Time
	cpSeq                       int64
	keys                        map[string]snapshot.Key
	institution                 snapshot.Institution
	anchors                     map[string][]snapshot.ListAnchor
	platform                    []snapshot.PlatformKey
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, registry: "test-registry", issuer: "0192f000-0000-7000-8000-00000000b001",
		now: time.Date(2026, 9, 20, 10, 0, 0, 0, time.UTC), anchors: map[string][]snapshot.ListAnchor{}}
	w.ops = key(t, "platform/registry_ops/v1", signing.PurposeRegistryOps)
	w.trustLog = key(t, "platform/trust_log/v1", signing.PurposeTrustLog)
	w.cred = key(t, "bank.credential_signing.v1", signing.PurposeCredentialSigning)
	w.status = key(t, "bank.status_signing.v1", signing.PurposeStatusSigning)
	w.institution = snapshot.Institution{ID: w.issuer, State: "ACTIVE", Capabilities: []snapshot.Capability{{LogSeq: 1, CanIssue: true}}}
	w.keys = map[string]snapshot.Key{
		w.cred.KeyID(): {KeyID: w.cred.KeyID(), InstitutionID: w.issuer, Purpose: "credential_signing", Alg: "Ed25519", Environment: "dev",
			Public: w.cred.PublicKey(), State: "ACTIVE", RegisteredLogSeq: 2, ActivatedLogSeq: 3},
		w.status.KeyID(): {KeyID: w.status.KeyID(), InstitutionID: w.issuer, Purpose: "status_signing", Alg: "Ed25519", Environment: "dev",
			Public: w.status.PublicKey(), State: "ACTIVE", RegisteredLogSeq: 4, ActivatedLogSeq: 5},
	}
	w.platform = []snapshot.PlatformKey{
		{KeyID: w.ops.KeyID(), Purpose: "registry_ops", Public: w.ops.PublicKey(), FromSeq: 1},
		{KeyID: w.trustLog.KeyID(), Purpose: "trust_log", Public: w.trustLog.PublicKey(), FromSeq: 1},
	}
	w.grow(20)
	return w
}

// grow appends n entries to the registry.
func (w *world) grow(n int) {
	for range n {
		d := make([]byte, 32)
		_, _ = rand.Read(d)
		w.links = append(w.links, snapshot.Link{LogSeq: int64(len(w.links) + 1), EntryType: "CREDENTIAL_LOGGED", BodyDigest: d})
	}
}

func (w *world) head(size int64) []byte {
	h := make([]byte, sha256.Size)
	for _, l := range w.links[:size] {
		h = snapshot.EntryHash(h, l.LogSeq, l.EntryType, l.BodyDigest)
	}
	return h
}

// checkpoint is the registry_ops key signing the head at size, issued at.
func (w *world) checkpoint(size int64, issuedAt time.Time, signer *signing.LocalSigner) snapshot.Checkpoint {
	w.cpSeq++
	head := w.head(size)
	sig, err := signing.Sign(signer, signing.CtxRegistryCheckpoint, signing.Header{Typ: "RegistryCheckpoint"}, map[string]any{
		"registry_id": w.registry, "checkpoint_seq": w.cpSeq, "tree_size": size, "head_hash": b64(head),
		"issued_at": issuedAt.Format(time.RFC3339Nano),
	})
	must(w.t, err)
	return snapshot.Checkpoint{RegistryID: w.registry, Seq: w.cpSeq, TreeSize: size, HeadHash: head, IssuedAt: issuedAt,
		SignedBytes: sig.SignedBytes, Signature: sig.Bytes, SignerKeyID: signer.KeyID()}
}

// snapshotAt is the registry at size, proving it extends since.
func (w *world) snapshotAt(since, size int64) snapshot.Snapshot {
	return snapshot.Snapshot{
		Checkpoint: w.checkpoint(size, w.now.Add(-time.Minute), w.ops), Since: since, Links: w.links[since:size],
		Institutions: map[string]snapshot.Institution{w.issuer: w.institution}, Keys: w.keys, PlatformKeys: w.platform,
		Lists: w.anchors,
	}
}

func (w *world) payload() portable.Payload {
	return portable.Payload{
		Schema: portable.Schema, CredentialID: "cred-1", CredentialLineageID: "lineage-1", Environment: "dev",
		IssuedAt: w.now.Add(-time.Hour).Format(time.RFC3339), ValidFrom: w.now.Add(-time.Hour).Format(time.RFC3339),
		ValidUntil: w.now.Add(365 * 24 * time.Hour).Format(time.RFC3339), EvidenceBasis: portable.BasisDirect,
		Assurance: portable.Assurance{OverallLevel: portable.AL2, Claims: []portable.ClaimAssurance{{Name: "legal_name", Level: portable.AL2,
			Methods: []string{"OVD_SOURCE_SIGNATURE"}, VerifiedAt: w.now.Add(-time.Hour).Format(time.RFC3339), Commitment: b64(make([]byte, 32))}}},
		VerificationSummary: portable.VerificationSummary{Document: portable.DocumentSummary{Result: "PASS", OVDTypes: []string{"PAN"},
			ProviderClasses: []string{"STAND_IN"}}},
		Provenance: portable.Provenance{CredentialSchemaVersion: portable.SchemaVersion, PolicyVersion: "policy-v1.0.0",
			ScoringEngineVersion: "score-stub-v0", FeatureSchemaVersion: "f", ThresholdsVersion: "t", ModelVersions: []string{}},
		DocumentCommitments: []string{}, EvidenceCommitments: []string{}, Status: portable.StatusRef{ListID: "sl-1", Index: 4242},
	}
}

// credential is p signed under a header naming issuer and keyID, by signer.
func (w *world) credential(p any, issuer, keyID string, signer *signing.LocalSigner) ([]byte, []byte) {
	signed, err := signing.Build(signing.CtxCredential,
		signing.Header{Typ: portable.HeaderType, IssuerInstitutionID: issuer, KeyID: keyID, Alg: signing.Ed25519}, p)
	must(w.t, err)
	sig, err := signer.Sign(signed)
	must(w.t, err)
	return signed, sig
}

func (w *world) receipt(signed []byte, logSeq int64, edit func(*portable.ReceiptPayload)) ([]byte, []byte) {
	sum := sha256.Sum256(signed)
	p := portable.ReceiptPayload{RegistryID: w.registry, LogSeq: logSeq, CredentialDigest: b64(sum[:]), IssuerInstitutionID: w.issuer,
		KeyID: w.cred.KeyID(), LoggedAt: w.now.Add(-time.Hour).Format(time.RFC3339)}
	if edit != nil {
		edit(&p)
	}
	s, err := signing.Sign(w.trustLog, signing.CtxIssuanceReceipt, signing.Header{Typ: portable.ReceiptHeaderType}, p)
	must(w.t, err)
	return s.SignedBytes, s.Bytes
}

// envelope is the bank's credential, receipted at logSeq.
func (w *world) envelope(logSeq int64) verifier.Envelope {
	signed, sig := w.credential(w.payload(), w.issuer, w.cred.KeyID(), w.cred)
	rs, rsig := w.receipt(signed, logSeq, nil)
	return verifier.Envelope{Signed: signed, Sig: sig, ReceiptSigned: rs, ReceiptSig: rsig}
}

func (w *world) verifier(env string) *verifier.Verifier {
	v, err := verifier.New(verifier.Config{Environment: env, Now: func() time.Time { return w.now }})
	must(w.t, err)
	return v
}

func expect(t *testing.T, name string, r verifier.Result, verdict verifier.Verdict, reason string) {
	t.Helper()
	if r.Verdict != verdict || (reason != "" && !slices.Contains(r.ReasonCodes, reason)) || (reason == "" && len(r.ReasonCodes) != 0) {
		t.Errorf("%s: %s %v, want %s %s", name, r.Verdict, r.ReasonCodes, verdict, reason)
	}
}

// V10: the bank's credential, its receipt and a fresh snapshot — VALID, with
// what the output contract names.
func TestAGoodCredentialIsValid(t *testing.T) {
	w := newWorld(t)
	v := w.verifier("dev")
	r := v.Verify(w.envelope(10), w.snapshotAt(0, 20))
	expect(t, "a good credential", r, verifier.Valid, "")
	if r.IssuerInstitution != w.issuer || r.KeyID != w.cred.KeyID() || r.ReceiptLogSeq != 10 || r.CheckpointSeq == 0 ||
		r.VerifierVersion == "" || r.Payload == nil {
		t.Fatalf("result %+v", r)
	}
	if cp, ok := v.Accepted(); !ok || cp.TreeSize != 20 {
		t.Fatalf("accepted %+v", cp)
	}
}

// T-SIG-02: any byte of the signed object changed → INVALID.
func TestAnyChangedByteIsInvalid(t *testing.T) {
	w := newWorld(t)
	env := w.envelope(10)
	snap := w.snapshotAt(0, 20)
	for _, i := range []int{0, 10, len(env.Signed) / 2, len(env.Signed) - 2} {
		changed := env
		changed.Signed = slices.Clone(env.Signed)
		changed.Signed[i] ^= 0x01
		if r := w.verifier("dev").Verify(changed, snap); r.Verdict != verifier.Invalid {
			t.Errorf("byte %d changed: %s %v", i, r.Verdict, r.ReasonCodes)
		}
	}
	// A changed value that is still canonical fails at the signature.
	p := w.payload()
	signed, _ := w.credential(p, w.issuer, w.cred.KeyID(), w.cred)
	_, otherSig := w.credential(func() portable.Payload { p.CredentialID = "cred-2"; return p }(), w.issuer, w.cred.KeyID(), w.cred)
	rs, rsig := w.receipt(signed, 10, nil)
	expect(t, "a signature over other bytes", w.verifier("dev").Verify(verifier.Envelope{Signed: signed, Sig: otherSig, ReceiptSigned: rs,
		ReceiptSig: rsig}, snap), verifier.Invalid, verifier.ReasonSignatureInvalid)
}

// T-SIG-03, T-SIG-04, T-SIG-10, T-SIG-11: the key must be the issuer's own
// credential_signing key, in the verifier's environment, under the algorithm
// the registry records; and the credential must be for that environment.
func TestTheKeyMustBeTheIssuersCredentialKey(t *testing.T) {
	w := newWorld(t)
	snap := w.snapshotAt(0, 20)
	check := func(name string, signed, sig []byte, verdict verifier.Verdict, reason string) {
		t.Helper()
		rs, rsig := w.receipt(signed, 10, func(p *portable.ReceiptPayload) {
			var obj signing.Object
			_ = portable.Strict(signed, &obj)
			p.IssuerInstitutionID, p.KeyID = obj.Hdr.IssuerInstitutionID, obj.Hdr.KeyID
		})
		expect(t, name, w.verifier("dev").Verify(verifier.Envelope{Signed: signed, Sig: sig, ReceiptSigned: rs, ReceiptSig: rsig}, snap), verdict, reason)
	}
	signed, sig := w.credential(w.payload(), "0192f000-0000-7000-8000-00000000b002", w.cred.KeyID(), w.cred)
	check("another issuer's header (T-SIG-03)", signed, sig, verifier.Invalid, verifier.ReasonKeyUnknown)
	signed, sig = w.credential(w.payload(), w.issuer, w.status.KeyID(), w.status)
	check("a status_signing key (T-SIG-04)", signed, sig, verifier.Invalid, verifier.ReasonKeyWrongPurpose)
	signed, sig = w.credential(w.payload(), w.issuer, "bank.credential_signing.v9", w.cred)
	check("a key the registry does not know", signed, sig, verifier.Invalid, verifier.ReasonKeyUnknown)

	k := w.keys[w.cred.KeyID()]
	k.Alg = "Ed448"
	w.keys[w.cred.KeyID()] = k
	signed, sig = w.credential(w.payload(), w.issuer, w.cred.KeyID(), w.cred)
	check("an algorithm the registry does not record (T-SIG-10)", signed, sig, verifier.Invalid, verifier.ReasonAlgMismatch)
	k.Alg = "Ed25519"
	w.keys[w.cred.KeyID()] = k

	// T-SIG-11: a dev credential to a test verifier.
	expect(t, "a dev credential to a test verifier", w.verifier("test").Verify(w.envelope(10), snap), verifier.Invalid,
		verifier.ReasonEnvironmentMismatch)
	test := w.payload()
	test.Environment = "test"
	signed, sig = w.credential(test, w.issuer, w.cred.KeyID(), w.cred)
	rs, rsig := w.receipt(signed, 10, nil)
	expect(t, "a test credential under a dev key", w.verifier("test").Verify(verifier.Envelope{Signed: signed, Sig: sig, ReceiptSigned: rs,
		ReceiptSig: rsig}, snap), verifier.Invalid, verifier.ReasonKeyEnvMismatch)
}

// T-SIG-05: a planned rotation leaves what was receipted before retirement
// VALID; nothing receipted after it is.
func TestARotatedKeysCredentialsStayValid(t *testing.T) {
	w := newWorld(t)
	k := w.keys[w.cred.KeyID()]
	k.State, k.RetiringLogSeq = "RETIRED", 15
	w.keys[w.cred.KeyID()] = k
	snap := w.snapshotAt(0, 20)
	expect(t, "receipted before retirement", w.verifier("dev").Verify(w.envelope(14), snap), verifier.Valid, "")
	expect(t, "receipted at retirement", w.verifier("dev").Verify(w.envelope(15), snap), verifier.Invalid, verifier.ReasonKeyNotActiveAtIssuance)
	expect(t, "receipted before activation", w.verifier("dev").Verify(w.envelope(2), snap), verifier.Invalid, verifier.ReasonKeyNotActiveAtIssuance)
}

// T-SIG-06 (C4): a compromised key's credentials are judged by their receipt's
// position — below the window VALID, within it SUSPECT, from the revocation
// INVALID — never by the signer's clock. A key revoked for other reasons
// leaves what it signed before VALID.
func TestACompromiseIsJudgedByPosition(t *testing.T) {
	w := newWorld(t)
	k := w.keys[w.cred.KeyID()]
	k.State, k.RevocationReason, k.CompromisedSinceLogSeq, k.RevokedLogSeq = "REVOKED", "COMPROMISED", 12, 16
	w.keys[w.cred.KeyID()] = k
	snap := w.snapshotAt(0, 20)
	expect(t, "below the window", w.verifier("dev").Verify(w.envelope(11), snap), verifier.Valid, "")
	expect(t, "within the window", w.verifier("dev").Verify(w.envelope(12), snap), verifier.Suspect, verifier.ReasonCompromiseWindow)
	expect(t, "at the revocation", w.verifier("dev").Verify(w.envelope(16), snap), verifier.Invalid, verifier.ReasonKeyRevokedAtIssuance)

	k.RevocationReason, k.CompromisedSinceLogSeq = "SUPERSEDED", 0
	w.keys[w.cred.KeyID()] = k
	expect(t, "superseded, receipted before", w.verifier("dev").Verify(w.envelope(15), snap), verifier.Valid, "")
	expect(t, "superseded, receipted after", w.verifier("dev").Verify(w.envelope(17), snap), verifier.Invalid, verifier.ReasonKeyRevokedAtIssuance)
}

// V4: the issuer must be in the snapshot, able to issue, and not revoked when
// the credential was logged.
func TestTheIssuerMustBeTrustedAtIssuance(t *testing.T) {
	w := newWorld(t)
	w.institution.RevokedLogSeq = 15
	snap := w.snapshotAt(0, 20)
	expect(t, "logged before the issuer's revocation", w.verifier("dev").Verify(w.envelope(14), snap), verifier.Valid, "")
	expect(t, "logged after it", w.verifier("dev").Verify(w.envelope(15), snap), verifier.Invalid, verifier.ReasonIssuerNotTrusted)
	// Capability is judged at the receipt's position: granted at 1, withdrawn
	// at 12.
	w.institution.RevokedLogSeq = 0
	w.institution.Capabilities = append(w.institution.Capabilities, snapshot.Capability{LogSeq: 12, CanIssue: false})
	expect(t, "logged while it could issue", w.verifier("dev").Verify(w.envelope(11), w.snapshotAt(0, 20)), verifier.Valid, "")
	expect(t, "logged after the capability went", w.verifier("dev").Verify(w.envelope(12), w.snapshotAt(0, 20)), verifier.Invalid,
		verifier.ReasonIssuerNotTrusted)
	snap = w.snapshotAt(0, 20)
	delete(snap.Institutions, w.issuer)
	expect(t, "an unknown issuer", w.verifier("dev").Verify(w.envelope(10), snap), verifier.Invalid, verifier.ReasonIssuerNotTrusted)
}

// T-SIG-07 (I1): a credential needs its receipt — present, signed by a
// root-certified trust_log key, for exactly these bytes, this issuer and key,
// this registry, and within the snapshot.
func TestACredentialNeedsItsReceipt(t *testing.T) {
	w := newWorld(t)
	snap := w.snapshotAt(0, 20)
	signed, sig := w.credential(w.payload(), w.issuer, w.cred.KeyID(), w.cred)
	with := func(rs, rsig []byte) verifier.Envelope {
		return verifier.Envelope{Signed: signed, Sig: sig, ReceiptSigned: rs, ReceiptSig: rsig}
	}
	rs, rsig := w.receipt(signed, 10, nil)
	expect(t, "no receipt", w.verifier("dev").Verify(with(nil, nil), snap), verifier.Invalid, verifier.ReasonReceiptMissing)
	bad := slices.Clone(rsig)
	bad[0] ^= 1
	expect(t, "a receipt whose signature fails", w.verifier("dev").Verify(with(rs, bad), snap), verifier.Invalid, verifier.ReasonReceiptInvalid)
	for name, edit := range map[string]func(*portable.ReceiptPayload){
		"another credential's digest": func(p *portable.ReceiptPayload) { p.CredentialDigest = b64(make([]byte, 32)) },
		"another issuer":              func(p *portable.ReceiptPayload) { p.IssuerInstitutionID = "0192f000-0000-7000-8000-00000000b002" },
		"another key":                 func(p *portable.ReceiptPayload) { p.KeyID = "bank.credential_signing.v2" },
		"another registry":            func(p *portable.ReceiptPayload) { p.RegistryID = "other-registry" },
	} {
		rs, rsig := w.receipt(signed, 10, edit)
		expect(t, name, w.verifier("dev").Verify(with(rs, rsig), snap), verifier.Invalid, verifier.ReasonReceiptMismatch)
	}
	rs, rsig = w.receipt(signed, 25, nil)
	expect(t, "a receipt beyond the snapshot", w.verifier("dev").Verify(with(rs, rsig), snap), verifier.Unknown, verifier.ReasonReceiptAhead)

	// A trust_log key the root never certified — or certified only later.
	w.platform[1].FromSeq = 11
	expect(t, "a receipt before its key's certification", w.verifier("dev").Verify(with(w.receipt(signed, 10, nil)), w.snapshotAt(0, 20)),
		verifier.Invalid, verifier.ReasonReceiptInvalid)
	w.platform = w.platform[:1]
	expect(t, "a receipt by an uncertified key", w.verifier("dev").Verify(with(w.receipt(signed, 10, nil)), w.snapshotAt(0, 20)),
		verifier.Invalid, verifier.ReasonReceiptInvalid)
}

// T-SIG-08: input that is not its own canonical form, has duplicate keys or
// floats, or carries a string an assembler did not normalise, is refused —
// never repaired.
func TestNonCanonicalInputIsRefused(t *testing.T) {
	w := newWorld(t)
	snap := w.snapshotAt(0, 20)
	env := w.envelope(10)
	s := string(env.Signed)
	for name, raw := range map[string]string{
		"leading whitespace": " " + s,
		"a duplicate key":    strings.Replace(s, `{"ctx":`, `{"ctx":"ukyc/credential/v1","ctx":`, 1),
		"a float":            strings.Replace(s, `"index":4242`, `"index":4242.0`, 1),
		"a needless escape":  strings.Replace(s, `"legal_name"`, `"legal\u005fname"`, 1),
	} {
		bad := env
		bad.Signed = []byte(raw)
		expect(t, name, w.verifier("dev").Verify(bad, snap), verifier.Invalid, verifier.ReasonNonCanonical)
	}
	p := w.payload()
	p.CredentialID = "café" // "café" with a combining accent: not NFC
	signed, sig := w.credential(p, w.issuer, w.cred.KeyID(), w.cred)
	rs, rsig := w.receipt(signed, 10, nil)
	expect(t, "a string not in NFC", w.verifier("dev").Verify(verifier.Envelope{Signed: signed, Sig: sig, ReceiptSigned: rs, ReceiptSig: rsig}, snap),
		verifier.Invalid, verifier.ReasonNonCanonical)
}

// T-SIG-09: once a verifier has accepted a checkpoint, a snapshot that rolls
// the registry back, forks it, or cannot show it grew from that checkpoint is
// refused.
func TestARolledBackOrForkedRegistryIsRefused(t *testing.T) {
	w := newWorld(t)
	v := w.verifier("dev")
	expect(t, "the first snapshot", v.Verify(w.envelope(10), w.snapshotAt(0, 20)), verifier.Valid, "")

	expect(t, "a smaller registry", v.Verify(w.envelope(10), w.snapshotAt(0, 18)), verifier.Invalid, verifier.ReasonSnapshotRollback)
	w.grow(5)
	expect(t, "a grown registry that proves it", v.Verify(w.envelope(10), w.snapshotAt(20, 25)), verifier.Valid, "")

	// A fork: entry 22 rewritten, the chain re-signed to a new head.
	forked := *w
	forked.links = slices.Clone(w.links)
	forked.links[21].BodyDigest = make([]byte, 32)
	forked.grow(2)
	expect(t, "a fork that grew", v.Verify(w.envelope(10), forked.snapshotAt(25, 27)), verifier.Invalid, verifier.ReasonSnapshotRollback)
	expect(t, "a fork at the same size", v.Verify(w.envelope(10), forked.snapshotAt(0, 25)), verifier.Invalid, verifier.ReasonSnapshotRollback)
	w.grow(2)
	expect(t, "links from before what was accepted", v.Verify(w.envelope(10), w.snapshotAt(20, 27)), verifier.Invalid,
		verifier.ReasonSnapshotRollback)
	expect(t, "the same registry, grown on from what was accepted", v.Verify(w.envelope(10), w.snapshotAt(25, 27)), verifier.Valid, "")
	if cp, _ := v.Accepted(); cp.TreeSize != 27 {
		t.Fatalf("the verifier accepted up to %d", cp.TreeSize)
	}
}

// V3: the checkpoint must be recent, and signed by a root-certified
// registry_ops key over what the snapshot says it is.
func TestTheSnapshotMustBeFreshAndSigned(t *testing.T) {
	w := newWorld(t)
	stale := w.snapshotAt(0, 20)
	stale.Checkpoint = w.checkpoint(20, w.now.Add(-11*time.Minute), w.ops)
	expect(t, "a stale snapshot", w.verifier("dev").Verify(w.envelope(10), stale), verifier.Unknown, verifier.ReasonSnapshotStale)
	forged := w.snapshotAt(0, 20)
	forged.Checkpoint = w.checkpoint(20, w.now, key(t, w.ops.KeyID(), signing.PurposeRegistryOps))
	expect(t, "a checkpoint by another key", w.verifier("dev").Verify(w.envelope(10), forged), verifier.Unknown, verifier.ReasonSnapshotInvalid)
	// A snapshot consistent in itself at 19 entries, carrying a checkpoint
	// that signed 20.
	lying := w.snapshotAt(0, 20)
	lying.Checkpoint.TreeSize, lying.Checkpoint.HeadHash, lying.Links = 19, w.head(19), w.links[:19]
	expect(t, "a checkpoint that says another size", w.verifier("dev").Verify(w.envelope(10), lying), verifier.Unknown, verifier.ReasonSnapshotInvalid)
	unchained := w.snapshotAt(0, 20)
	unchained.Links = unchained.Links[1:]
	expect(t, "a first snapshot whose links do not reach its head", w.verifier("dev").Verify(w.envelope(10), unchained), verifier.Unknown,
		verifier.ReasonSnapshotInvalid)
}

// T-SIG-12: a signature made in another context — a status list's — does not
// verify as a credential's.
func TestAnotherContextsSignatureIsNotACredentials(t *testing.T) {
	w := newWorld(t)
	list, listSig := w.list(1, 0, nil)
	expect(t, "status-list bytes as a credential", w.verifier("dev").Verify(verifier.Envelope{Signed: list, Sig: listSig}, w.snapshotAt(0, 20)),
		verifier.Invalid, verifier.ReasonWrongContext)
	// A credential's payload and header, signed in another context.
	elsewhere, err := signing.Build(signing.CtxStatusList,
		signing.Header{Typ: portable.HeaderType, IssuerInstitutionID: w.issuer, KeyID: w.cred.KeyID(), Alg: signing.Ed25519}, w.payload())
	must(t, err)
	sig, err := w.cred.Sign(elsewhere)
	must(t, err)
	rs, rsig := w.receipt(elsewhere, 10, nil)
	expect(t, "a credential signed in the status-list context", w.verifier("dev").Verify(verifier.Envelope{Signed: elsewhere, Sig: sig,
		ReceiptSigned: rs, ReceiptSig: rsig}, w.snapshotAt(0, 20)), verifier.Invalid, verifier.ReasonWrongContext)
}

// V2: a schema version this verifier does not read is refused, not guessed at.
func TestAnUnknownSchemaVersionIsRefused(t *testing.T) {
	w := newWorld(t)
	p := w.payload()
	p.Provenance.CredentialSchemaVersion = "99"
	signed, sig := w.credential(p, w.issuer, w.cred.KeyID(), w.cred)
	rs, rsig := w.receipt(signed, 10, nil)
	expect(t, "schema version 99", w.verifier("dev").Verify(verifier.Envelope{Signed: signed, Sig: sig, ReceiptSigned: rs, ReceiptSig: rsig},
		w.snapshotAt(0, 20)), verifier.Invalid, verifier.ReasonSchemaUnsupported)
}

// list is the bank's status list at a version, with entries set, anchored at
// anchorSeq (0: not anchored).
func (w *world) list(version, anchorSeq int64, entries map[int]int) ([]byte, []byte) {
	bits := make([]byte, portable.MinStatusListSize*portable.BitsPerEntry/8)
	for i, v := range entries {
		must(w.t, portable.SetEntry(bits, i, v))
	}
	encoded, err := portable.EncodeBits(bits)
	must(w.t, err)
	s, err := signing.Sign(w.status, signing.CtxStatusList, signing.Header{Typ: portable.StatusListHeaderType, IssuerInstitutionID: w.issuer},
		portable.StatusListPayload{ListID: "sl-1", ListVersion: version, BitsPerEntry: 2, Size: portable.MinStatusListSize,
			Encoding: portable.StatusListEncoding, Bits: encoded, PublishedAt: w.now.Add(-2 * time.Minute).Format(time.RFC3339),
			NextPublicationBy: w.now.Add(13 * time.Minute).Format(time.RFC3339)})
	must(w.t, err)
	if anchorSeq > 0 {
		sum := sha256.Sum256(s.SignedBytes)
		k := snapshot.ListKey(w.issuer, "sl-1")
		w.anchors[k] = append(w.anchors[k], snapshot.ListAnchor{IssuerInstitutionID: w.issuer, ListID: "sl-1", Version: version,
			LogSeq: anchorSeq, Digest: sum[:], KeyID: w.status.KeyID()})
	}
	return s.SignedBytes, s.Bytes
}

// 08 §25.2: the list must be the issuer's, signed by its status_signing key
// valid where the registry anchored it, fresh, and never older than a version
// already seen; then its two bits say the status.
func TestStatusComesFromAnAnchoredFreshList(t *testing.T) {
	w := newWorld(t)
	v := w.verifier("dev")
	p := w.payload()
	check := func(name string, list, sig []byte, verdict verifier.Verdict, status verifier.Status, reason string) {
		t.Helper()
		r := v.Status(p, w.issuer, list, sig, w.snapshotAt(0, 20))
		if r.Verdict != verdict || r.Status != status || (reason != "" && !slices.Contains(r.ReasonCodes, reason)) {
			t.Errorf("%s: %+v, want %s %s %s", name, r, verdict, status, reason)
		}
	}
	l2, s2 := w.list(2, 12, map[int]int{4242: portable.StatusRevoked})
	check("a revoked credential", l2, s2, verifier.Valid, verifier.StatusRevoked, "")
	l3, s3 := w.list(3, 14, map[int]int{4242: portable.StatusSuspended})
	check("a newer version", l3, s3, verifier.Valid, verifier.StatusSuspended, "")
	check("the older version again", l2, s2, verifier.Invalid, "", verifier.ReasonStatusListRollback)
	l4, s4 := w.list(4, 0, nil)
	check("a version the snapshot has not anchored", l4, s4, verifier.Unknown, "", verifier.ReasonStatusListNotAnchored)
	// Two lists signed under one version: only the anchored one counts.
	w.list(4, 15, map[int]int{4242: portable.StatusRevoked})
	check("another list under an anchored version", l4, s4, verifier.Unknown, "", verifier.ReasonStatusListNotAnchored)
	l5, s5 := w.list(5, 16, nil)
	check("an ACTIVE entry", l5, s5, verifier.Valid, verifier.StatusActive, "")

	w.now = w.now.Add(20 * time.Minute)
	check("a stale list", l5, s5, verifier.Unknown, "", verifier.ReasonStatusDataStale)
	w.now = w.now.Add(-20 * time.Minute)

	k := w.keys[w.status.KeyID()]
	k.RevokedLogSeq, k.RevocationReason, k.CompromisedSinceLogSeq = 17, "COMPROMISED", 16
	w.keys[w.status.KeyID()] = k
	check("a list anchored in its key's compromise window", l5, s5, verifier.Invalid, "", verifier.ReasonStatusListInvalid)
	k.RevokedLogSeq, k.RevocationReason, k.CompromisedSinceLogSeq = 0, "", 0
	w.keys[w.status.KeyID()] = k

	other := w.payload()
	other.Status.ListID = "sl-2"
	if r := v.Status(other, w.issuer, l5, s5, w.snapshotAt(0, 20)); r.Verdict != verifier.Invalid {
		t.Errorf("another list's bytes: %+v", r)
	}
	if r := v.Status(p, "0192f000-0000-7000-8000-00000000b002", l5, s5, w.snapshotAt(0, 20)); r.Verdict != verifier.Invalid {
		t.Errorf("a list checked against another issuer: %+v", r)
	}
}

// §14.4: a credential is valid from valid_from to valid_until, with a minute's
// tolerance either side.
func TestValidityHasAToleranceEitherSide(t *testing.T) {
	w := newWorld(t)
	v := w.verifier("dev")
	p := w.payload()
	p.ValidFrom, p.ValidUntil = w.now.Add(30*time.Second).Format(time.RFC3339), w.now.Add(-30*time.Second).Format(time.RFC3339)
	if _, err := v.Validity(p); err != nil {
		t.Fatalf("within the tolerance: %v", err)
	}
	p.ValidFrom = w.now.Add(2 * time.Minute).Format(time.RFC3339)
	if reason, err := v.Validity(p); err == nil || reason != verifier.ReasonNotYetValid {
		t.Fatalf("not yet valid: %s %v", reason, err)
	}
	p.ValidFrom, p.ValidUntil = w.now.Add(-time.Hour).Format(time.RFC3339), w.now.Add(-2*time.Minute).Format(time.RFC3339)
	if reason, err := v.Validity(p); err == nil || reason != verifier.ReasonExpired {
		t.Fatalf("expired: %s %v", reason, err)
	}
}

// A relier that restarts restores its verifier's state, and with it its
// rollback protection: it still refuses a registry or list older than it saw.
func TestRestoredStateKeepsRollbackProtection(t *testing.T) {
	w := newWorld(t)
	first := w.verifier("dev")
	expect(t, "the first snapshot", first.Verify(w.envelope(10), w.snapshotAt(0, 20)), verifier.Valid, "")
	l2, s2 := w.list(2, 12, nil)
	if r := first.Status(w.payload(), w.issuer, l2, s2, w.snapshotAt(0, 20)); r.Verdict != verifier.Valid {
		t.Fatalf("list v2: %+v", r)
	}
	l1, s1 := w.list(1, 11, nil)

	restarted := w.verifier("dev")
	restarted.Restore(first.State())
	expect(t, "an older registry after a restart", restarted.Verify(w.envelope(10), w.snapshotAt(0, 18)), verifier.Invalid,
		verifier.ReasonSnapshotRollback)
	if r := restarted.Status(w.payload(), w.issuer, l1, s1, w.snapshotAt(0, 20)); r.Verdict != verifier.Invalid {
		t.Fatalf("an older list after a restart: %+v", r)
	}
	restarted.Restore(w.verifier("dev").State())
	if cp, ok := restarted.Accepted(); !ok || cp.TreeSize != 20 {
		t.Fatalf("restoring an empty state moved the verifier back to %+v", cp)
	}
	older := w.verifier("dev")
	expect(t, "an older verifier's snapshot", older.Verify(w.envelope(10), w.snapshotAt(0, 18)), verifier.Valid, "")
	if r := older.Status(w.payload(), w.issuer, l1, s1, w.snapshotAt(0, 18)); r.Verdict != verifier.Valid {
		t.Fatalf("list v1 to an older verifier: %+v", r)
	}
	restarted.Restore(older.State())
	if cp, ok := restarted.Accepted(); !ok || cp.TreeSize != 20 {
		t.Fatalf("restoring an older state moved the verifier back to %+v", cp)
	}
	if r := restarted.Status(w.payload(), w.issuer, l1, s1, w.snapshotAt(0, 20)); r.Verdict != verifier.Invalid {
		t.Fatalf("restoring an older state moved the list back: %+v", r)
	}
}
