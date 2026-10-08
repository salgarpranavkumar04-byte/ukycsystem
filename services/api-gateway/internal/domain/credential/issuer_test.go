package credential_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/commit"
	"ukyc/services/api-gateway/internal/crypto/envelope"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
	"ukyc/services/api-gateway/internal/testenv"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v", err)
	}
}

// registry is the trust signer, which a test can take down or interrupt.
type registry struct {
	mu     sync.Mutex
	inner  *trust.Receipts
	down   bool
	before func()
}

func (r *registry) LogCredential(ctx context.Context, signed, sig []byte) (trust.Receipt, error) {
	r.mu.Lock()
	down, before := r.down, r.before
	r.mu.Unlock()
	if down {
		return trust.Receipt{}, trust.ErrSignerUnavailable
	}
	if before != nil {
		before()
	}
	return r.inner.LogCredential(ctx, signed, sig)
}

func (r *registry) set(down bool) { r.mu.Lock(); r.down = down; r.mu.Unlock() }

type fixture struct {
	s        *testenv.Stack
	tn       testenv.IssuingTenant
	agents   *testenv.Agents
	registry *registry
	trustLog *signing.LocalSigner
	issuer   *credential.Issuer
}

func newFixture(t *testing.T, holderBinding bool, opts ...func(*credential.Options)) *fixture {
	t.Helper()
	s := testenv.New(t)
	f := &fixture{s: s, tn: s.IssuingTenant(t, holderBinding), agents: testenv.NewAgents()}
	var receipts *trust.Receipts
	f.trustLog, receipts = s.TrustLog(t)
	f.registry = &registry{inner: receipts}
	f.agents.Add(t, f.tn.InstitutionID, "dev", f.tn.CredentialKey, f.tn.StatusKey)
	o := credential.Options{Env: "dev", RegistryID: s.Registry.RegistryID(), ActorID: "svc_issuance",
		Name: "issuer-test-" + uuid.NewString()[:8], MaxAttempts: 3, BackoffBase: time.Millisecond, BackoffMax: time.Millisecond}
	for _, fn := range opts {
		fn(&o)
	}
	var err error
	f.issuer, err = credential.NewIssuer(s.App, s.Pool, s.Keys, s.Blocks, s.Policies, f.agents, f.registry, o)
	must(t, err)
	return f
}

func (f *fixture) request(t *testing.T, session uuid.UUID) uuid.UUID {
	t.Helper()
	id, err := f.issuer.Request(context.Background(), credential.IssueRequest{TenantID: f.tn.ID, SessionID: session,
		CommandID: uuid.NewString(), Actor: applier.Actor{Kind: fsm.ActorService, ID: "svc_issuance"}})
	must(t, err)
	return id
}

// verified onboards a new person and requests their credential.
func (f *fixture) verified(t *testing.T) (session, block, job uuid.UUID) {
	t.Helper()
	session, block = f.s.Verified(t, f.tn.Tenant, "issued-"+uuid.NewString()[:8])
	return session, block, f.request(t, session)
}

type jobRow struct {
	state, failure            string
	attempts                  int
	signature, orphan, digest []byte
	agentCounter              *int64
	credentialID              *uuid.UUID
}

func (f *fixture) job(t *testing.T, id uuid.UUID) jobRow {
	t.Helper()
	var j jobRow
	var failure *string
	must(t, f.s.Pool.QueryRow(context.Background(), `
		SELECT state, failure_reason, attempts, signature, orphan_signature_digest, credential_digest, agent_counter, credential_id
		  FROM issuance_jobs WHERE issuance_job_id = $1`, id).Scan(&j.state, &failure, &j.attempts, &j.signature, &j.orphan, &j.digest,
		&j.agentCounter, &j.credentialID))
	if failure != nil {
		j.failure = *failure
	}
	return j
}

func (f *fixture) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	must(t, f.s.Pool.QueryRow(context.Background(), sql, args...).Scan(&n))
	return n
}

// compromise declares the bank's credential key compromised from its
// registration: after it, nothing new is signed or logged under it.
func (f *fixture) compromise(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	k, err := trust.LoadKey(ctx, f.s.Pool, f.s.Registry.RegistryID(), f.tn.CredentialKey.KeyID())
	must(t, err)
	must(t, f.s.Governance.DeclareKeyCompromise(ctx, trust.KeyCompromiseRequest{KeyID: k.KeyID,
		CompromisedSinceLogSeq: k.RegisteredLogSeq, Principal: "prin_gov", CommandID: uuid.NewString()}))
}

func (f *fixture) suspend(t *testing.T, block uuid.UUID) {
	t.Helper()
	must(t, f.s.Blocks.Suspend(context.Background(), identityblock.LifecycleRequest{TenantID: f.tn.ID, InstitutionID: f.tn.InstitutionID,
		BlockID: block, ReasonCode: "CUSTOMER_REQUEST", Principal: "prin_bank", CommandID: uuid.NewString()}))
}

// A job that ended without a credential holds nothing: no index, no usable
// disclosure key, no credential row.
func (f *fixture) leftNothing(t *testing.T, id uuid.UUID) {
	t.Helper()
	if n := f.count(t, `SELECT count(*) FROM credentials WHERE issuance_job_id = $1`, id); n != 0 {
		t.Fatal("a failed issuance left a credential")
	}
	if n := f.count(t, `SELECT count(*) FROM status_list_allocations WHERE issuance_job_id = $1`, id); n != 0 {
		t.Fatal("a failed issuance kept its status index")
	}
	if n := f.count(t, `SELECT count(*) FROM credential_disclosures d JOIN wrapped_deks w ON w.dek_id = d.dek_id
		WHERE d.issuance_job_id = $1 AND w.destroyed_at IS NULL`, id); n != 0 {
		t.Fatal("a failed issuance kept a usable disclosure key")
	}
}

// 04 §14.7 end to end: a VERIFIED session's credential is assembled, signed by
// the bank's own agent, receipted by the registry and issued — and what was
// issued is exactly a PortableCredential a relier can check: the issuer's
// signature under its registry key, the receipt under the root-certified
// trust_log key over the credential's digest, commitments that open to the
// encrypted disclosures, and a validity bounded by the block's CDD date.
func TestAVerifiedSessionIssuesACredential(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	session, block, id := f.verified(t)
	if again := f.request(t, session); again != id {
		t.Fatalf("a second request made job %s beside %s", again, id)
	}
	must(t, f.issuer.Advance(ctx, id))
	j := f.job(t, id)
	if j.state != string(credential.JobCompleted) || j.credentialID == nil || j.orphan != nil {
		t.Fatalf("job %+v", j)
	}
	// §30.12: the job keeps the agent's signing-log counter beside the
	// signature, so reconciliation can find the line; the next is later.
	_, _, next := f.verified(t)
	must(t, f.issuer.Advance(ctx, next))
	if n := f.job(t, next); j.agentCounter == nil || *j.agentCounter < 1 || n.agentCounter == nil || *n.agentCounter <= *j.agentCounter {
		t.Fatalf("agent counters %v then %v", j.agentCounter, n.agentCounter)
	}

	var (
		signed, sig []byte
		receiptRaw  []byte
		state, list string
		index       int
		validUntil  time.Time
		logSeq      int64
	)
	must(t, f.s.Pool.QueryRow(ctx, `
		SELECT signed_bytes, signature, receipt, state, status_list_id, status_index, valid_until, receipt_log_seq
		  FROM credentials WHERE credential_id = $1`, *j.credentialID).Scan(&signed, &sig, &receiptRaw, &state, &list, &index, &validUntil, &logSeq))
	if state != string(credential.StateActive) {
		t.Fatalf("credential state %s", state)
	}
	key := f.tn.CredentialKey
	obj, err := signing.Verify(signing.Key{KeyID: key.KeyID(), Purpose: signing.PurposeCredentialSigning, Algorithm: signing.Ed25519,
		Public: key.PublicKey()}, signing.CtxCredential, signed, sig)
	must(t, err)
	if obj.Hdr.IssuerInstitutionID != f.tn.InstitutionID.String() || obj.Hdr.Typ != portable.HeaderType {
		t.Fatalf("header %+v", obj.Hdr)
	}
	p, err := portable.ParsePayload(obj.Payload)
	must(t, err)
	if p.Environment != "dev" || p.EvidenceBasis != portable.BasisDirect || p.Status.ListID != list || p.Status.Index != index ||
		p.CredentialID != j.credentialID.String() || p.Supersedes != "" || p.HolderBinding != nil {
		t.Fatalf("payload %+v", p)
	}
	if p.VerificationSummary.InitialLiveness == nil || p.VerificationSummary.IdentityMatch == nil || p.Assurance.OverallLevel != portable.AL2 {
		t.Fatalf("a source-signed document with live evidence: %+v, %+v", p.VerificationSummary, p.Assurance)
	}
	if len(p.DocumentCommitments) == 0 || len(p.EvidenceCommitments) == 0 || p.Provenance.PolicyVersion != "policy-v1.0.0" {
		t.Fatalf("commitments or provenance missing: %+v", p)
	}

	var stored credential.StoredReceipt
	must(t, json.Unmarshal(receiptRaw, &stored))
	receiptBytes, _ := base64.RawURLEncoding.DecodeString(stored.SignedBytes)
	receiptSig, _ := base64.RawURLEncoding.DecodeString(stored.Sig)
	robj, err := signing.Verify(signing.Key{KeyID: f.trustLog.KeyID(), Purpose: signing.PurposeTrustLog, Algorithm: signing.Ed25519,
		Public: f.trustLog.PublicKey()}, signing.CtxIssuanceReceipt, receiptBytes, receiptSig)
	must(t, err)
	var rp portable.ReceiptPayload
	must(t, portable.Strict(robj.Payload, &rp))
	sum := sha256.Sum256(signed)
	if rp.CredentialDigest != base64.RawURLEncoding.EncodeToString(sum[:]) || rp.LogSeq != logSeq || rp.KeyID != key.KeyID() {
		t.Fatalf("receipt %+v for log_seq %d", rp, logSeq)
	}

	// §14.4: the testenv block's CDD falls due within the hour, well before
	// the policy's year.
	b, err := identityblock.Load(ctx, f.s.Pool, f.tn.ID, block)
	must(t, err)
	if !validUntil.Equal(b.CDDDueAt.UTC().Truncate(time.Second)) || p.ValidUntil != validUntil.UTC().Format(time.RFC3339) {
		t.Fatalf("valid_until %s (payload %s), CDD due %s", validUntil, p.ValidUntil, b.CDDDueAt)
	}

	// The commitments open to the encrypted disclosures, and to nothing else.
	d := f.disclosures(t, id)
	if len(d.Claims) != len(p.Assurance.Claims) || len(d.Claims) == 0 {
		t.Fatalf("%d openings for %d claims", len(d.Claims), len(p.Assurance.Claims))
	}
	for i, c := range p.Assurance.Claims {
		o := d.Claims[i]
		salt, err := commit.DecodeSalt(o.Salt)
		must(t, err)
		digest, _ := base64.RawURLEncoding.DecodeString(c.Commitment)
		must(t, commit.Verify(commit.Commitment{Name: c.Name, Digest: digest}, commit.Disclosure{Name: o.Name, Value: o.Value, Salt: salt}))
		if err := commit.Verify(commit.Commitment{Name: c.Name, Digest: digest}, commit.Disclosure{Name: o.Name, Value: o.Value + "x", Salt: salt}); err == nil {
			t.Fatal("a commitment opened to another value")
		}
	}
	if len(d.Documents) != len(p.DocumentCommitments) || len(d.Evidence) != len(p.EvidenceCommitments) {
		t.Fatalf("openings: %d documents, %d evidence", len(d.Documents), len(d.Evidence))
	}

	if n := f.count(t, `SELECT count(*) FROM credential_status_events WHERE credential_id = $1 AND status = 'ACTIVE' AND reason_code = 'ISSUED'`, *j.credentialID); n != 1 {
		t.Fatalf("%d ISSUED status events", n)
	}
	if n := f.count(t, `SELECT count(*) FROM status_lists WHERE list_id = $1 AND dirty AND allocated >= 1`, list); n != 1 {
		t.Fatal("the status list is not marked for publication")
	}
	entries, err := trust.Entries(ctx, f.s.Pool, f.s.Registry.RegistryID(), 1, 0)
	must(t, err)
	if _, err := trust.Project(entries); err != nil || entries[logSeq-1].Type != trust.EntryCredentialLogged {
		t.Fatalf("the registry at %d: %v", logSeq, err)
	}
}

func (f *fixture) disclosures(t *testing.T, jobID uuid.UUID) credential.Disclosures {
	t.Helper()
	var (
		ct []byte
		w  keyprovider.WrappedDEK
		p  string
	)
	must(t, f.s.Pool.QueryRow(context.Background(), `
		SELECT d.disclosures_ct, w.dek_id, w.owner_institution_id, w.purpose, w.kek_id, w.kek_version, w.wrap_nonce, w.wrapped_key
		  FROM credential_disclosures d JOIN wrapped_deks w ON w.dek_id = d.dek_id WHERE d.issuance_job_id = $1`, jobID).Scan(
		&ct, &w.DEKID, &w.OwnerInstitutionID, &p, &w.KEKID, &w.KEKVersion, &w.WrapNonce, &w.WrappedKey))
	w.Purpose = keyprovider.KEKPurpose(p)
	dek, err := f.s.Keys.UnwrapDEK(context.Background(), w, keyprovider.DecryptAuthorization{TenantID: f.tn.ID.String(),
		Principal: "svc_issuance", PrincipalKind: keyprovider.KindService, InstitutionID: f.tn.InstitutionID.String(),
		PurposeOfUse: keyprovider.UseIssuanceAssembly, ObjectType: "credential_disclosures", ObjectID: jobID.String(), BasisRef: jobID.String()})
	must(t, err)
	sealed, err := envelope.Decode(ct)
	must(t, err)
	plain, err := envelope.Open(dek, credential.DisclosuresAAD(f.tn.ID, f.tn.InstitutionID, jobID, w.DEKID), sealed)
	must(t, err)
	var d credential.Disclosures
	must(t, json.Unmarshal(plain, &d))
	return d
}

// A request is refused for what it can judge itself: a session that is not
// VERIFIED, or a policy that does not issue.
func TestAnIssuanceRequestNeedsAVerifiedSessionAndAnIssuingPolicy(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	actor := applier.Actor{Kind: fsm.ActorService, ID: "svc_issuance"}
	_, err := f.issuer.Request(ctx, credential.IssueRequest{TenantID: f.tn.ID, SessionID: uuid.New(), CommandID: uuid.NewString(), Actor: actor})
	if !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("a session that does not exist: %v", err)
	}
	open, err := f.s.Orchestrator.CreateSession(ctx, onboarding.CreateRequest{TenantID: f.tn.ID, InstitutionID: f.tn.InstitutionID,
		Subtype: "INITIAL", Principal: "prin_onboarding", CommandID: uuid.NewString()})
	must(t, err)
	_, err = f.issuer.Request(ctx, credential.IssueRequest{TenantID: f.tn.ID, SessionID: open.SessionID, CommandID: uuid.NewString(), Actor: actor})
	var notVerified *fsm.Error
	if !errors.As(err, &notVerified) || notVerified.Reason != credential.ReasonSessionNotVerified {
		t.Fatalf("a session not yet verified: %v", err)
	}
	plain := f.s.Tenant(t)
	session, _ := f.s.Verified(t, plain, "no-issuance-"+uuid.NewString()[:8])
	_, err = f.issuer.Request(ctx, credential.IssueRequest{TenantID: plain.ID, SessionID: session, CommandID: uuid.NewString(), Actor: actor})
	var fe *fsm.Error
	if !errors.As(err, &fe) || fe.Reason != credential.ReasonIssuanceNotConfigured {
		t.Fatalf("a policy without issuance: %v", err)
	}
}

// §30.12: an institution asking for issuance it cannot have is told at once,
// 422 with the reason, and no job is made; asking again for a job it already
// has returns that job.
func TestAnInstitutionAskingIsToldWhyAtOnce(t *testing.T) {
	ctx := context.Background()
	asks := func(f *fixture, session uuid.UUID) (uuid.UUID, error) {
		return f.issuer.Request(ctx, credential.IssueRequest{TenantID: f.tn.ID, SessionID: session, CommandID: uuid.NewString(),
			Actor: applier.Actor{Kind: fsm.ActorIssuer, ID: "prin_bank"}})
	}
	refused := func(t *testing.T, f *fixture, session uuid.UUID, reason string) {
		t.Helper()
		_, err := asks(f, session)
		var fe *fsm.Error
		if !errors.As(err, &fe) || fe.Code != fsm.CodePreconditionFailed || fe.Reason != reason {
			t.Fatalf("want 422 %s, got %v", reason, err)
		}
		if n := f.count(t, `SELECT count(*) FROM issuance_jobs WHERE session_id = $1`, session); n != 0 {
			t.Fatal("a refused request made a job")
		}
	}
	t.Run("holder binding with no holder reference", func(t *testing.T) {
		f := newFixture(t, true)
		session, _ := f.s.Verified(t, f.tn.Tenant, "unbound-"+uuid.NewString()[:8])
		refused(t, f, session, credential.ReasonNoHolderReference)
	})
	t.Run("an issuer that may not issue", func(t *testing.T) {
		f := newFixture(t, false)
		session, _ := f.s.Verified(t, f.tn.Tenant, "held-"+uuid.NewString()[:8])
		must(t, f.s.Governance.Suspend(ctx, trust.DecisionRequest{InstitutionID: f.tn.InstitutionID, ReasonCode: "SUPERVISORY_HOLD",
			Principal: "prin_gov", CommandID: uuid.NewString()}))
		refused(t, f, session, credential.ReasonIssuerCannotIssue)
	})
	t.Run("no ACTIVE credential key", func(t *testing.T) {
		f := newFixture(t, false)
		session, _, id := f.verified(t)
		f.compromise(t)
		if again, err := asks(f, session); err != nil || again != id {
			t.Fatalf("asking again for job %s: %s, %v", id, again, err)
		}
		other, _ := f.s.Verified(t, f.tn.Tenant, "keyless-"+uuid.NewString()[:8])
		refused(t, f, other, credential.ReasonNoActiveKey)
	})
	t.Run("what may be issued is made", func(t *testing.T) {
		f := newFixture(t, false)
		session, _ := f.s.Verified(t, f.tn.Tenant, "asked-"+uuid.NewString()[:8])
		id, err := asks(f, session)
		must(t, err)
		if j := f.job(t, id); j.state != string(credential.JobRequested) {
			t.Fatalf("job %+v", j)
		}
	})
}

// failingClaims is a block store that cannot be read.
type failingClaims struct{}

func (failingClaims) ReadClaims(context.Context, uuid.UUID, uuid.UUID, int, keyprovider.DecryptAuthorization) (identityblock.Claims, error) {
	return identityblock.Claims{}, errors.New("the block store is not answering")
}

// §30.12 WORKER(5): assembly that cannot complete is retried within its own
// budget, smaller than the budget for reaching an agent, then fails.
func TestAssemblyHasItsOwnBudget(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	is, err := credential.NewIssuer(f.s.App, f.s.Pool, f.s.Keys, failingClaims{}, f.s.Policies, f.agents, f.registry,
		credential.Options{Env: "dev", RegistryID: f.s.Registry.RegistryID(), ActorID: "svc_issuance", Name: "assembly-" + uuid.NewString()[:8],
			MaxAttempts: 10, AssemblyAttempts: 3, BackoffBase: time.Millisecond, BackoffMax: time.Millisecond})
	must(t, err)
	_, _, id := f.verified(t)
	for attempt := 1; attempt <= 2; attempt++ {
		if err := is.Advance(ctx, id); err == nil {
			t.Fatal("an unreadable block reported no error")
		}
		if j := f.job(t, id); j.state != string(credential.JobRequested) || j.attempts != attempt {
			t.Fatalf("attempt %d: %+v", attempt, j)
		}
	}
	_ = is.Advance(ctx, id)
	if j := f.job(t, id); j.state != "FAILED" || j.failure != credential.ReasonAssemblyFailed {
		t.Fatalf("after assembly's budget: %+v", j)
	}
	f.leftNothing(t, id)
}

// What the request cannot judge, assembly does: each missing condition ends
// the job FAILED with its reason, holding nothing.
func TestAssemblyFailsWhatCannotBeIssued(t *testing.T) {
	ctx := context.Background()
	t.Run("no ACTIVE credential key", func(t *testing.T) {
		f := newFixture(t, false)
		_, _, id := f.verified(t)
		f.compromise(t)
		must(t, f.issuer.Advance(ctx, id))
		if j := f.job(t, id); j.state != "FAILED" || j.failure != credential.ReasonNoActiveKey {
			t.Fatalf("job %+v", j)
		}
		f.leftNothing(t, id)
	})
	t.Run("an issuer that may not issue", func(t *testing.T) {
		f := newFixture(t, false)
		_, _, id := f.verified(t)
		must(t, f.s.Governance.Suspend(ctx, trust.DecisionRequest{InstitutionID: f.tn.InstitutionID, ReasonCode: "SUPERVISORY_HOLD",
			Principal: "prin_gov", CommandID: uuid.NewString()}))
		must(t, f.issuer.Advance(ctx, id))
		if j := f.job(t, id); j.state != "FAILED" || j.failure != credential.ReasonIssuerCannotIssue {
			t.Fatalf("job %+v", j)
		}
		f.leftNothing(t, id)
	})
	t.Run("holder binding with no holder reference", func(t *testing.T) {
		f := newFixture(t, true)
		_, _, id := f.verified(t)
		must(t, f.issuer.Advance(ctx, id))
		if j := f.job(t, id); j.state != "FAILED" || j.failure != credential.ReasonNoHolderReference {
			t.Fatalf("job %+v", j)
		}
		f.leftNothing(t, id)
	})
}

// T-FR-08: while the bank's agent cannot be reached the job waits in
// SIGNATURE_PENDING, retrying, with no credential; when the budget is spent it
// fails, and nothing was signed. A job whose agent returns in time completes.
func TestAnUnreachableAgentIsRetriedThenFails(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	_, _, id := f.verified(t)
	f.agents.SetDown(true)
	for attempt := 1; attempt <= 2; attempt++ {
		if err := f.issuer.Advance(ctx, id); err == nil {
			t.Fatal("an unreachable agent reported no error")
		}
		if j := f.job(t, id); j.state != "SIGNATURE_PENDING" || j.attempts != attempt || j.signature != nil {
			t.Fatalf("attempt %d: %+v", attempt, j)
		}
		if n := f.count(t, `SELECT count(*) FROM credentials WHERE issuance_job_id = $1`, id); n != 0 {
			t.Fatal("a credential exists before its signature")
		}
	}
	_ = f.issuer.Advance(ctx, id)
	if j := f.job(t, id); j.state != "FAILED" || j.failure != credential.ReasonAgentUnavailable || j.orphan != nil {
		t.Fatalf("after the budget: %+v", j)
	}
	f.leftNothing(t, id)

	_, _, recovered := f.verified(t)
	_ = f.issuer.Advance(ctx, recovered)
	f.agents.SetDown(false)
	must(t, f.issuer.Advance(ctx, recovered))
	if j := f.job(t, recovered); j.state != "COMPLETED" {
		t.Fatalf("an agent back within the budget: %+v", j)
	}
}

// T-FR-09: an agent that refuses — here, one configured for another
// environment, whose schema refuses a dev credential — fails the job at once,
// and nothing is signed.
func TestARefusingAgentFailsTheJob(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	f.agents.Add(t, f.tn.InstitutionID, "test", f.tn.CredentialKey)
	_, _, id := f.verified(t)
	must(t, f.issuer.Advance(ctx, id))
	if j := f.job(t, id); j.state != "FAILED" || j.failure != credential.ReasonAgentRefused || j.signature != nil || j.attempts != 0 {
		t.Fatalf("job %+v", j)
	}
	f.leftNothing(t, id)
	var reasons []string
	must(t, f.s.Pool.QueryRow(ctx, `
		SELECT reason_codes FROM audit_records WHERE target_id = $1 AND audit_type = 'ISSUANCE_FAILED'`, id.String()).Scan(&reasons))
	if !slices.Contains(reasons, credential.ReasonAgentRefused) {
		t.Fatalf("the failure's audit reasons: %v", reasons)
	}
}

// An agent whose key under the registered key id is not the registered key
// is caught: the signature must verify under the registry's key, not the
// agent's word.
func TestASignatureMustVerifyUnderTheRegistryKey(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	impostor := testenv.LocalKey(t, f.tn.CredentialKey.KeyID(), signing.PurposeCredentialSigning)
	f.agents.Add(t, f.tn.InstitutionID, "dev", impostor)
	_, _, id := f.verified(t)
	must(t, f.issuer.Advance(ctx, id))
	if j := f.job(t, id); j.state != "FAILED" || j.failure != credential.ReasonSignatureInvalid {
		t.Fatalf("job %+v", j)
	}
	f.leftNothing(t, id)
}

// T-FR-10: while the trust signer is down the signed job waits in
// RECEIPT_PENDING; when the budget is spent it fails and keeps the signature's
// digest as an orphan for reconciliation. A receipt the registry refuses —
// the key revoked since it signed — fails at once, with the orphan too.
func TestAnUnavailableTrustSignerLeavesAnOrphanSignature(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	_, _, id := f.verified(t)
	f.registry.set(true)
	for range 3 {
		_ = f.issuer.Advance(ctx, id)
	}
	j := f.job(t, id)
	if j.state != "FAILED" || j.failure != credential.ReasonTrustSignerUnavailable || j.signature == nil || string(j.orphan) != string(j.digest) {
		t.Fatalf("job %+v", j)
	}
	f.leftNothing(t, id)
	if n := f.count(t, `SELECT count(*) FROM registry_receipts WHERE credential_digest = $1`, j.digest); n != 0 {
		t.Fatal("a credential was logged while the trust signer was down")
	}

	_, _, refused := f.verified(t)
	_ = f.issuer.Advance(ctx, refused)
	if j := f.job(t, refused); j.state != "RECEIPT_PENDING" {
		t.Fatalf("job %+v", j)
	}
	f.compromise(t)
	f.registry.set(false)
	must(t, f.issuer.Advance(ctx, refused))
	if j := f.job(t, refused); j.state != "FAILED" || j.failure != credential.ReasonReceiptRefused || string(j.orphan) != string(j.digest) {
		t.Fatalf("job %+v", j)
	}
	f.leftNothing(t, refused)
}

// §30.12 cancellation follows the block: a job not yet dispatched is
// CANCELLED when its block is suspended; one already waiting on the agent
// fails when it finds the block not ACTIVE, before asking for a signature.
func TestIssuanceFollowsItsBlock(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	_, block, id := f.verified(t)
	f.suspend(t, block)
	if j := f.job(t, id); j.state != "CANCELLED" {
		t.Fatalf("a requested job on a suspended block: %+v", j)
	}
	f.leftNothing(t, id)

	_, block2, waiting := f.verified(t)
	f.agents.SetDown(true)
	_ = f.issuer.Advance(ctx, waiting)
	f.suspend(t, block2)
	f.agents.SetDown(false)
	must(t, f.issuer.Advance(ctx, waiting))
	if j := f.job(t, waiting); j.state != "FAILED" || j.failure != credential.ReasonBlockNotActive || j.signature != nil {
		t.Fatalf("a dispatched job on a suspended block: %+v", j)
	}
	f.leftNothing(t, waiting)

	// Suspended while its receipt is being logged: the credential is logged
	// but never issued, and the signature is kept as an orphan.
	_, block3, late := f.verified(t)
	f.registry.mu.Lock()
	f.registry.before = func() {
		f.suspend(t, block3)
	}
	f.registry.mu.Unlock()
	must(t, f.issuer.Advance(ctx, late))
	if j := f.job(t, late); j.state != "FAILED" || j.failure != credential.ReasonBlockNotActive || string(j.orphan) != string(j.digest) {
		t.Fatalf("a job whose block was suspended during its receipt: %+v", j)
	}
	f.leftNothing(t, late)
}

// §14.5: a CDD refresh re-issues. The new credential continues the lineage,
// names what it supersedes, and the old one is SUPERSEDED with its event.
func TestARefreshedBlockReissuesInTheLineage(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	person := "refreshed-" + uuid.NewString()[:8]
	session, block := f.s.Verified(t, f.tn.Tenant, person)
	first := f.request(t, session)
	must(t, f.issuer.Advance(ctx, first))
	refresh := f.s.Refreshed(t, f.tn.Tenant, person, block)
	second := f.request(t, refresh)
	must(t, f.issuer.Advance(ctx, second))
	a, b := f.job(t, first), f.job(t, second)
	if b.state != "COMPLETED" || a.credentialID == nil || b.credentialID == nil {
		t.Fatalf("jobs %+v, %+v", a, b)
	}
	var (
		oldState, oldLineage, newLineage string
		supersedes                       *uuid.UUID
	)
	must(t, f.s.Pool.QueryRow(ctx, `SELECT state, lineage_id::text FROM credentials WHERE credential_id = $1`, *a.credentialID).Scan(&oldState, &oldLineage))
	must(t, f.s.Pool.QueryRow(ctx, `SELECT lineage_id::text, supersedes FROM credentials WHERE credential_id = $1`, *b.credentialID).Scan(&newLineage, &supersedes))
	if oldState != "SUPERSEDED" || newLineage != oldLineage || supersedes == nil || *supersedes != *a.credentialID {
		t.Fatalf("old %s in %s; new in %s superseding %v", oldState, oldLineage, newLineage, supersedes)
	}
	if n := f.count(t, `SELECT count(*) FROM credential_status_events WHERE credential_id = $1 AND status = 'SUPERSEDED'`, *a.credentialID); n != 1 {
		t.Fatal("the supersession has no status event")
	}
}

// The worker finds VERIFIED sessions with no job, and leases due jobs so two
// workers never advance one job at once.
func TestTheWorkerRequestsAndLeases(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	session, _ := f.s.Verified(t, f.tn.Tenant, "swept-"+uuid.NewString()[:8])
	issuing := []credential.IssuingPolicy{{InstitutionID: f.tn.InstitutionID, Version: "policy-v1.0.0"}}
	n, err := f.issuer.RequestDue(ctx, issuing, []uuid.UUID{f.tn.ID}, 10)
	if err != nil || n != 1 {
		t.Fatalf("requested %d: %v", n, err)
	}
	if n, _ := f.issuer.RequestDue(ctx, issuing, []uuid.UUID{f.tn.ID}, 10); n != 0 {
		t.Fatalf("a second sweep requested %d more", n)
	}
	var id uuid.UUID
	must(t, f.s.Pool.QueryRow(ctx, `SELECT issuance_job_id FROM issuance_jobs WHERE session_id = $1`, session).Scan(&id))

	// Another worker holds the lease: this one leaves the job alone.
	_, err = f.s.Pool.Exec(ctx, `UPDATE issuance_jobs SET leased_until = now() + interval '1 minute', leased_by = 'other' WHERE issuance_job_id = $1`, id)
	must(t, err)
	if n, err := f.issuer.RunDue(ctx, []uuid.UUID{f.tn.ID}, 10); err != nil || n != 0 {
		t.Fatalf("advanced %d leased jobs: %v", n, err)
	}
	_, err = f.s.Pool.Exec(ctx, `UPDATE issuance_jobs SET leased_until = now() - interval '1 second' WHERE issuance_job_id = $1`, id)
	must(t, err)
	var wg sync.WaitGroup
	counts := make([]int, 3)
	for i := range counts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			counts[i], _ = f.issuer.RunDue(ctx, []uuid.UUID{f.tn.ID}, 10)
		}()
	}
	wg.Wait()
	if counts[0]+counts[1]+counts[2] != 1 || f.job(t, id).state != "COMPLETED" {
		t.Fatalf("workers advanced %v; job %+v", counts, f.job(t, id))
	}
}

// Indexes are drawn at random within the open list, and a list past its fill
// threshold gives way to a new one.
func TestAFullStatusListOpensANewOne(t *testing.T) {
	ctx := context.Background()
	// One allocation fills a list.
	f := newFixture(t, false, func(o *credential.Options) { o.ListFill = 1.0 / float64(portable.MinStatusListSize) })
	_, _, a := f.verified(t)
	_, _, b := f.verified(t)
	must(t, f.issuer.Advance(ctx, a))
	must(t, f.issuer.Advance(ctx, b))
	var lists int
	must(t, f.s.Pool.QueryRow(ctx, `
		SELECT count(DISTINCT status_list_id) FROM credentials WHERE issuance_job_id = ANY($1)`, []uuid.UUID{a, b}).Scan(&lists))
	if lists != 2 {
		t.Fatalf("two credentials share %d list(s) that each hold one", lists)
	}
}

// A block with an ACTIVE holder reference issues a bound credential
// (ISSUER_ENROLLED_FACE_1TO1), and the reference's expiry bounds its validity
// (§14.4). Enrollment itself is biometricref's, admissible only while a block
// is provisional; here the reference row is written directly, as the schema
// owner past the admissibility trigger, so this test is about what issuance
// does with one.
func TestAHolderReferenceBindsTheCredential(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, true)
	_, block, id := f.verified(t)
	reference, _ := f.bindHolder(t, block)

	must(t, f.issuer.Advance(ctx, id))
	j := f.job(t, id)
	if j.state != "COMPLETED" {
		t.Fatalf("job %+v", j)
	}
	var (
		signed     []byte
		validUntil time.Time
		expires    time.Time
		boundTo    *uuid.UUID
	)
	must(t, f.s.Pool.QueryRow(ctx, `SELECT signed_bytes, valid_until, holder_reference_id FROM credentials WHERE issuance_job_id = $1`, id).
		Scan(&signed, &validUntil, &boundTo))
	if boundTo == nil || *boundTo != reference {
		t.Fatalf("the credential records its binding to %v, not %s", boundTo, reference)
	}
	if _, err := f.s.Pool.Exec(ctx, `UPDATE credentials SET holder_reference_id = NULL WHERE issuance_job_id = $1`, id); err == nil {
		t.Fatal("a credential's binding was removed")
	}
	must(t, f.s.Pool.QueryRow(ctx, `SELECT expires_at FROM holder_biometric_references WHERE block_id = $1`, block).Scan(&expires))
	var obj signing.Object
	must(t, json.Unmarshal(signed, &obj))
	p, err := portable.ParsePayload(obj.Payload)
	must(t, err)
	if p.HolderBinding == nil || p.HolderBinding.Method != credential.HolderBindingFace || p.HolderBinding.EnrollmentAssurance != portable.AL2 {
		t.Fatalf("holder binding %+v", p.HolderBinding)
	}
	if !validUntil.Equal(expires.UTC().Truncate(time.Second)) {
		t.Fatalf("valid_until %s, reference expires %s", validUntil, expires)
	}
}

// A key revoked while the job waited on the agent: the agent's signature is
// valid, but under a key no longer ACTIVE. The job fails and keeps the
// signature as an orphan, never logged.
func TestASignatureByAKeyRevokedMeanwhileIsAnOrphan(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	_, _, id := f.verified(t)
	f.agents.SetDown(true)
	_ = f.issuer.Advance(ctx, id)
	f.compromise(t)
	f.agents.SetDown(false)
	must(t, f.issuer.Advance(ctx, id))
	j := f.job(t, id)
	if j.state != "FAILED" || j.failure != credential.ReasonKeyNotActive || j.signature == nil || string(j.orphan) != string(j.digest) {
		t.Fatalf("job %+v", j)
	}
	f.leftNothing(t, id)
	if n := f.count(t, `SELECT count(*) FROM registry_receipts WHERE credential_digest = $1`, j.digest); n != 0 {
		t.Fatal("a signature by a revoked key was logged")
	}
}

// A job for a block version that a CDD refresh has since replaced issues
// nothing: the credential would commit to claims the bank no longer holds.
func TestAJobForASupersededBlockVersionFails(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, false)
	person := "stale-" + uuid.NewString()[:8]
	session, block := f.s.Verified(t, f.tn.Tenant, person)
	stale := f.request(t, session)
	f.s.Refreshed(t, f.tn.Tenant, person, block)
	must(t, f.issuer.Advance(ctx, stale))
	if j := f.job(t, stale); j.state != "FAILED" || j.failure != credential.ReasonBlockVersionSuperseded {
		t.Fatalf("job %+v", j)
	}
	f.leftNothing(t, stale)
}

// §34.2 C: a policy that issues but not on its own leaves issuance to the
// institution's request, which then runs like any other.
func TestAManualPolicyIssuesOnRequest(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	agents := s.Issuing(t)
	bank := s.IssuingTenant(t, false, testenv.ManualIssuance())
	agents.Add(t, bank.InstitutionID, "dev", bank.CredentialKey, bank.StatusKey)
	session, _ := s.Verified(t, bank.Tenant, "manual-"+uuid.NewString()[:8])
	id, err := s.Issuer.Request(ctx, credential.IssueRequest{TenantID: bank.ID, SessionID: session, CommandID: uuid.NewString(),
		Actor: applier.Actor{Kind: fsm.ActorIssuer, ID: "prin_bank-officer"}})
	must(t, err)
	must(t, s.Issuer.Advance(ctx, id))
	var state string
	must(t, s.Pool.QueryRow(ctx, `SELECT state FROM issuance_jobs WHERE issuance_job_id = $1`, id).Scan(&state))
	if state != "COMPLETED" {
		t.Fatalf("a requested issuance under a manual policy: %s", state)
	}
}
