package testenv

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/kycchange"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// IssuingTenant is an institution registered in the stack's trust registry,
// approved to issue, with ACTIVE credential_signing and status_signing keys.
type IssuingTenant struct {
	Tenant
	Admin         *signing.LocalSigner
	CredentialKey *signing.LocalSigner
	StatusKey     *signing.LocalSigner
}

const issuanceSection = `issuance:
  issue_credential: %t
  portable_claims: [legal_name, date_of_birth, subject_token]
  max_credential_age_days: 365
  require_holder_binding: %t
`

// IssuingOption varies an issuing tenant's policy.
type IssuingOption func(*issuingPolicy)

type issuingPolicy struct{ manual bool }

// ManualIssuance is a policy that issues only when the institution asks:
// issue_credential false.
func ManualIssuance() IssuingOption { return func(p *issuingPolicy) { p.manual = true } }

// LocalKey is a fresh Ed25519 key of a purpose, held in process.
func LocalKey(t testing.TB, id string, purpose signing.Purpose) *signing.LocalSigner {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	k, err := signing.NewLocalSigner(id, purpose, private)
	must(t, err)
	return k
}

// IssuingTenant registers an institution through governance, the way
// trustctl and the API do: registered with its admin key, the key proven,
// approved to issue, a credential_signing key registered with the admin
// co-signature and activated, and a status_signing key likewise. Its policy
// issues credentials.
func (s *Stack) IssuingTenant(t testing.TB, requireHolderBinding bool, opts ...IssuingOption) IssuingTenant {
	t.Helper()
	var ip issuingPolicy
	for _, o := range opts {
		o(&ip)
	}
	reg, admin := s.register(t, "Issuing Bank", true)

	key := s.RegisterKey(t, reg.InstitutionID, admin, signing.PurposeCredentialSigning, 1, nil)
	s.ActivateKey(t, key.KeyID())
	status := s.RegisterKey(t, reg.InstitutionID, admin, signing.PurposeStatusSigning, 1, nil)
	s.ActivateKey(t, status.KeyID())

	tn := Tenant{ID: reg.TenantID, InstitutionID: reg.InstitutionID}
	for _, p := range keyprovider.KEKPurposes() {
		_, err := s.Keys.GenerateKEK(tn.InstitutionID.String(), p)
		must(t, err)
	}
	pol, err := policy.Parse([]byte(fmt.Sprintf(policyTemplate, tn.InstitutionID, relyingDefault)+
		fmt.Sprintf(issuanceSection, !ip.manual, requireHolderBinding)), "dev")
	must(t, err)
	must(t, s.Policies.Add(pol))
	return IssuingTenant{Tenant: tn, Admin: admin, CredentialKey: key, StatusKey: status}
}

// RegisterKey registers a new key of an institution's, co-signed by its admin
// key and, when it replaces one, vouched for by the key it replaces.
func (s *Stack) RegisterKey(t testing.TB, institutionID uuid.UUID, admin *signing.LocalSigner, purpose signing.Purpose, version int,
	predecessor *signing.LocalSigner) *signing.LocalSigner {
	t.Helper()
	key, err := s.TryRegisterKey(t, institutionID, admin, purpose, version, predecessor)
	must(t, err)
	return key
}

// TryRegisterKey is RegisterKey for a registration that is meant to be
// refused: it returns the registry's error rather than ending the test. A
// compromised key vouching for its successor is the case that needs it.
func (s *Stack) TryRegisterKey(t testing.TB, institutionID uuid.UUID, admin *signing.LocalSigner, purpose signing.Purpose,
	version int, predecessor *signing.LocalSigner) (*signing.LocalSigner, error) {
	t.Helper()
	ctx := context.Background()
	key := LocalKey(t, fmt.Sprintf("%s.%s.v%d", institutionID, purpose, version), purpose)
	nonce, _, err := s.Governance.IssueKeyNonce(ctx, institutionID, uuid.NewString())
	must(t, err)
	r := trust.KeyRecord{
		RegistryID: s.Registry.RegistryID(), InstitutionID: institutionID.String(), KeyID: key.KeyID(), Purpose: string(purpose),
		Alg: string(signing.Ed25519), PublicKey: base64.RawURLEncoding.EncodeToString(key.PublicKey()), Environment: "dev",
		ValidUntil: time.Now().Add(180 * 24 * time.Hour).UTC().Format(time.RFC3339), RegistryNonce: nonce,
	}
	if predecessor != nil {
		r.PreviousKeyID = predecessor.KeyID()
	}
	pop, err := r.PoP()
	must(t, err)
	popSig, err := key.Sign(pop)
	must(t, err)
	cosign, err := r.Cosign(admin.KeyID())
	must(t, err)
	cosignSig, err := admin.Sign(cosign)
	must(t, err)
	req := trust.KeyRegistrationRequest{Record: r, PoPSignature: popSig, AdminSignature: cosignSig,
		InstitutionID: institutionID, Principal: "prin_testenv-bank-admin", CommandID: uuid.NewString()}
	if predecessor != nil {
		cont, err := r.Continuity()
		must(t, err)
		req.ContinuitySignature, err = predecessor.Sign(cont)
		must(t, err)
	}
	if _, _, err := s.Governance.RegisterKey(ctx, req); err != nil {
		return nil, err
	}
	return key, nil
}

// ActivateKey is governance approving a registered key.
func (s *Stack) ActivateKey(t testing.TB, keyID string) {
	t.Helper()
	must(t, s.Governance.ActivateKey(context.Background(), trust.KeyDecisionRequest{KeyID: keyID,
		Principal: "prin_testenv-governance", CommandID: uuid.NewString()}))
}

// TrustLog is a trust_log key the stack's root has certified in its registry,
// and the receipts it signs.
func (s *Stack) TrustLog(t testing.TB) (*signing.LocalSigner, *trust.Receipts) {
	t.Helper()
	key := LocalKey(t, "platform/trust_log/v1", signing.PurposeTrustLog)
	cert, err := trust.SignCertification(s.Root, trust.Certification{
		RegistryID: s.Registry.RegistryID(), CertifiedKeyID: key.KeyID(), Purpose: string(signing.PurposeTrustLog), Alg: "Ed25519",
		PublicKey: base64.RawURLEncoding.EncodeToString(key.PublicKey()), NotBeforeSeq: 1,
		NotAfter: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
	})
	must(t, err)
	_, err = s.Registry.Append(context.Background(), trust.EntryRootCertification, cert)
	must(t, err)
	r, err := trust.NewReceipts(s.Registry, key)
	must(t, err)
	return key, r
}

// register registers an institution through governance, proves its admin key
// and approves it to rely, and to issue when asked.
func (s *Stack) register(t testing.TB, name string, canIssue bool) (trust.Registration, *signing.LocalSigner) {
	t.Helper()
	ctx := context.Background()
	const gov = "prin_testenv-governance"
	registryID := s.Registry.RegistryID()
	admin := LocalKey(t, "admin-"+uuid.NewString()[:8], signing.PurposeInstitutionAdmin)
	reg, err := s.Governance.Register(ctx, trust.RegisterRequest{
		LegalEntityRef: "LEI-" + uuid.NewString(), DisplayName: name, Environment: "dev",
		AdminKeyID: admin.KeyID(), AdminPublicKey: admin.PublicKey(), CanIssue: canIssue, CanRely: true,
		Principal: gov, CommandID: uuid.NewString(),
	})
	must(t, err)
	pop, err := trust.PoPFor(registryID, reg.InstitutionID, admin.KeyID(), signing.PurposeInstitutionAdmin, admin.PublicKey(), "dev", reg.Nonce)
	must(t, err)
	popSig, err := admin.Sign(pop)
	must(t, err)
	must(t, s.Governance.SubmitAdminProof(ctx, trust.AdminProofRequest{InstitutionID: reg.InstitutionID, Nonce: reg.Nonce,
		Signature: popSig, Principal: gov, CommandID: uuid.NewString()}))
	must(t, s.Governance.Approve(ctx, trust.DecisionRequest{InstitutionID: reg.InstitutionID, ReasonCode: "DUE_DILIGENCE_COMPLETE",
		CanIssue: canIssue, CanRely: true, Principal: gov, CommandID: uuid.NewString()}))
	return reg, admin
}

// RelyingTenant is an institution registered in the trust registry and
// approved to rely on credentials, not to issue them: Bank B.
func (s *Stack) RelyingTenant(t testing.TB) Tenant {
	t.Helper()
	reg, _ := s.register(t, "Relying Bank", false)
	tn := Tenant{ID: reg.TenantID, InstitutionID: reg.InstitutionID}
	for _, p := range keyprovider.KEKPurposes() {
		_, err := s.Keys.GenerateKEK(tn.InstitutionID.String(), p)
		must(t, err)
	}
	pol, err := policy.Parse([]byte(fmt.Sprintf(policyTemplate, tn.InstitutionID, relyingDefault)), "dev")
	must(t, err)
	must(t, s.Policies.Add(pol))
	return tn
}

// Issued onboards a person at an issuing tenant and issues their credential,
// returning it and its block. The stack must be Issuing, with the tenant's
// keys in its agents.
func (s *Stack) Issued(t testing.TB, tn IssuingTenant, person string) (credentialID, blockID uuid.UUID) {
	t.Helper()
	session, block := s.Verified(t, tn.Tenant, person)
	return s.issue(t, tn, session, block, person)
}

// IssuedBoundExpiringIn issues a bound credential whose validity ends after d
// rather than after the policy's lifetime, by bringing the block's CDD date
// forward before the credential is assembled.
//
// §14.4 takes the shortest of the policy's lifetime, the block's CDD date and
// every document's expiry, so this is the issuer's own lever and not a forged
// credential: what is signed is what the rule produces.
//
// It exists because expiry is otherwise unreachable. Issuance refuses a
// credential that would already be expired (ReasonValidityEmpty), and the
// shortest lifetime the policy schema admits is a day — while the verifier will
// not judge anything on a trust snapshot older than ten minutes. A credential
// that expires within that window is the only way to see F18 happen.
func (s *Stack) IssuedBoundExpiringIn(t testing.TB, tn IssuingTenant, person string, d time.Duration) (credentialID, blockID uuid.UUID) {
	t.Helper()
	session, block := s.Enrolled(t, tn.Tenant, person)
	if _, err := s.Pool.Exec(context.Background(),
		`UPDATE identity_blocks SET cdd_due_at = now() + $2::interval WHERE block_id = $1`,
		block, d.String()); err != nil {
		t.Fatalf("testenv: bring the CDD date forward: %v", err)
	}
	return s.issue(t, tn, session, block, person)
}

// IssuedBound is Issued for a holder who consented to reuse enrollment: the
// credential is bound to their reference, and can be presented.
func (s *Stack) IssuedBound(t testing.TB, tn IssuingTenant, person string) (credentialID, blockID uuid.UUID) {
	t.Helper()
	session, block := s.Enrolled(t, tn.Tenant, person)
	return s.issue(t, tn, session, block, person)
}

// Sign runs these tenants' unfinished issuance jobs, as the issuance worker
// does. A change asks for its successor and then waits for the job; this is
// what makes the job run.
//
// The tenants are required in all but name: a shared development database holds
// other tests' jobs, and advancing one of those races with the test that owns
// it — which looks like an invariant failing in a test that did nothing wrong.
func (s *Stack) Sign(t testing.TB, tenants ...uuid.UUID) int {
	t.Helper()
	ctx := context.Background()
	var filter any
	if len(tenants) > 0 {
		filter = tenants
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT issuance_job_id FROM issuance_jobs
		 WHERE state NOT IN ('COMPLETED', 'FAILED', 'CANCELLED') AND created_at >= $1
		   AND ($2::uuid[] IS NULL OR tenant_id = ANY($2::uuid[]))
		 ORDER BY created_at`, s.startedAt, filter)
	must(t, err)
	var jobs []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		must(t, rows.Scan(&id))
		jobs = append(jobs, id)
	}
	rows.Close()
	must(t, rows.Err())
	for _, id := range jobs {
		// A job whose agent cannot be reached reports an error and retries
		// until its budget is spent; running it to the end here is what makes
		// FAILED an outcome the caller can assert on rather than an error.
		for range 5 {
			_ = s.Issuer.Advance(ctx, id)
			v, err := credential.LoadJob(ctx, s.Pool, tenantOf(t, s, id), id)
			must(t, err)
			if v.State == credential.JobCompleted || v.State == credential.JobFailed || v.State == credential.JobCancelled {
				break
			}
		}
	}
	return len(jobs)
}

func tenantOf(t testing.TB, s *Stack, jobID uuid.UUID) uuid.UUID {
	t.Helper()
	var tenant uuid.UUID
	must(t, s.Pool.QueryRow(context.Background(), `SELECT tenant_id FROM issuance_jobs WHERE issuance_job_id = $1`,
		jobID).Scan(&tenant))
	return tenant
}

// Change records a KYC change on an institution's own block and drives it as
// far as it goes on its own, returning the change's id. What it does next —
// re-issuance, the hand-off, the propagation — follows from Sign, Follow and
// Propagate.
func (s *Stack) Change(t testing.TB, tn IssuingTenant, block uuid.UUID, changeType, claim string,
	with ...Document) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	person := "changed-" + uuid.NewString()[:8]
	ch, err := s.Changes.Detect(ctx, kycchange.DetectRequest{
		TenantID: tn.ID, InstitutionID: tn.InstitutionID, BlockID: block,
		Source: kycchange.SourceCustomerRequest, ChangeType: changeType, Claims: []string{claim},
		Principal: "prin_bank", CommandID: uuid.NewString(),
	})
	must(t, err)
	if _, err := s.Changes.Advance(ctx, tn.ID, ch.ChangeID); err != nil {
		must(t, err)
	}
	fresh, err := s.Changes.Read(ctx, tn.ID, ch.ChangeID)
	must(t, err)
	if fresh.SessionID == nil {
		t.Fatalf("testenv: the change was refused (%s: %s)", fresh.State, fresh.Reason)
	}
	must(t, s.RunSession(t, tn.Tenant, person, *fresh.SessionID, with...))
	// The change follows its own re-verification, which is what asks for the
	// successor. Running the job and the hand-off is the caller's: Sign, then
	// Follow again.
	s.Follow(t, tn.ID)
	return ch.ChangeID
}

// Agents is the set of institution agents this stack signs through.
func (s *Stack) Agents() *Agents { return s.agents }

func (s *Stack) issue(t testing.TB, tn IssuingTenant, session, block uuid.UUID, person string) (uuid.UUID, uuid.UUID) {
	t.Helper()
	if s.Issuer == nil {
		t.Fatal("testenv: issuing needs an Issuing stack")
	}
	ctx := context.Background()
	job, err := s.Issuer.Request(ctx, credential.IssueRequest{TenantID: tn.ID, SessionID: session, CommandID: uuid.NewString(),
		Actor: applier.Actor{Kind: fsm.ActorService, ID: "svc_issuance"}})
	must(t, err)
	must(t, s.Issuer.Advance(ctx, job))
	v, err := credential.LoadJob(ctx, s.Pool, tn.ID, job)
	must(t, err)
	if v.State != credential.JobCompleted || v.CredentialID == nil {
		t.Fatalf("testenv: issuance for %s ended %s", person, v.State)
	}
	return *v.CredentialID, block
}
