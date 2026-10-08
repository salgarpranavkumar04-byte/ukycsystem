package reuse_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/domain/reuse"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/snapshot"
	"ukyc/services/api-gateway/internal/testenv"
	"ukyc/services/api-gateway/internal/verifier"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func reasonOf(err error) string {
	var e *fsm.Error
	if err == nil {
		return ""
	}
	if !errors.As(err, &e) {
		return err.Error()
	}
	return e.Reason
}

// snapshots hands the intake one snapshot, so a test can say what the registry
// looked like when the intake ran.
type snapshots struct{ snap snapshot.Snapshot }

func (s snapshots) Latest(context.Context, snapshot.Checkpoint) (snapshot.Snapshot, error) {
	return s.snap, nil
}

// delivered is an issuer, a relier and a delivery between them, collected.
type delivered struct {
	s        *testenv.Stack
	issuer   testenv.IssuingTenant
	relier   testenv.Tenant
	transfer testenv.Transferred
	// person is the stand-in fixture the holder is, so the same person can
	// present the same credential again.
	person string
}

func newDelivered(t *testing.T) delivered {
	t.Helper()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	person := "reused-" + uuid.NewString()[:8]
	d := s.Delivered(t, issuer, relier, person)
	s.Retrieve(t, relier, d.TransferID)
	return delivered{s: s, issuer: issuer, relier: relier, transfer: d, person: person}
}

func (d delivered) open(t *testing.T, subtype string) (onboarding.Created, error) {
	t.Helper()
	return d.s.Orchestrator.CreateReuseSession(context.Background(), onboarding.ReuseRequest{
		TenantID: d.relier.ID, InstitutionID: d.relier.InstitutionID, TransferID: d.transfer.TransferID,
		Subtype: subtype, Principal: "prin_relier", CommandID: uuid.NewString()})
}

// T-GR-02: Bank B onboards on what it received. The intake verifies the
// delivery as a relier must — the issuer's signature and receipt, the
// presentation receipt's audience, the claims against their commitments, the
// purpose — and Bank B's own policy decides on it.
func TestAReuseSessionDecidesOnTheDelivery(t *testing.T) {
	ctx := context.Background()
	d := newDelivered(t)
	created, err := d.open(t, onboarding.SubtypeClaims)
	must(t, err)

	d.s.Drive(t, d.relier, created.SessionID)
	var state, decision string
	must(t, d.s.Pool.QueryRow(ctx, `
		SELECT s.state, d.outcome FROM verification_sessions s
		  JOIN decisions d ON d.session_id = s.session_id AND d.state = 'FINAL'
		 WHERE s.session_id = $1`, created.SessionID).Scan(&state, &decision))
	if state != "VERIFIED" || decision != "VERIFIED" {
		t.Fatalf("session %s with a %s decision", state, decision)
	}

	// The evidence: one CREDENTIAL_REUSE record in the reuse context, PASS,
	// carrying the class of the holder check it rests on rather than its own.
	var (
		result, context_, class string
		signals                 map[string]any
	)
	must(t, d.s.Pool.QueryRow(ctx, `
		SELECT result, context, provider_class, signals FROM evidence
		 WHERE session_id = $1 AND evidence_type = 'CREDENTIAL_REUSE'`,
		created.SessionID).Scan(&result, &context_, &class, &signals))
	if result != "PASS" || context_ != "ONBOARDING_REUSE" {
		t.Fatalf("the intake recorded %s in context %s", result, context_)
	}
	if class != string(verification.ClassStandIn) {
		t.Fatalf("the intake's provider class is %s, not the stand-in holder check's", class)
	}
	if signals["issuer_institution_id"] != d.issuer.InstitutionID.String() {
		t.Fatalf("signals name issuer %v", signals["issuer_institution_id"])
	}
	if signals["credential_verdict"] != "VALID" {
		t.Fatalf("the credential's verdict was %v", signals["credential_verdict"])
	}
	// No claim value reaches the evidence: the signals are counts and verdicts.
	for key, value := range signals {
		if strings.Contains(strings.ToLower(key), "claim") {
			if _, isString := value.(string); isString {
				t.Errorf("signal %s carries %v", key, value)
			}
		}
	}

	// The relier now holds a customer: an ACTIVE block whose origin records
	// that it was never verified here.
	var blockState, origin string
	must(t, d.s.Pool.QueryRow(ctx, `SELECT state, origin FROM identity_blocks WHERE block_id = $1`,
		created.BlockID).Scan(&blockState, &origin))
	if blockState != "ACTIVE" {
		t.Fatalf("the relier's block is %s", blockState)
	}
	if origin != identityblock.OriginReuse {
		t.Fatalf("the relier's block says it came from %s", origin)
	}
}

// §30.4's REUSE preconditions: a delivery of this institution's own, collected,
// and onboarded on once.
func TestWhatCannotOpenAReuseSession(t *testing.T) {
	d := newDelivered(t)

	if _, err := d.open(t, "CDD_REFRESH"); reasonOf(err) != onboarding.ReasonSubtypeUnsupported {
		t.Errorf("a full-onboarding subtype opened a reuse session: %v", err)
	}
	// The session's kind must match what the holder presented. A link-only
	// session on a delivery of claims would link on claims nobody asked to link.
	_, ownBlock := d.s.Verified(t, d.relier, "already-"+uuid.NewString()[:8])
	_, err := d.s.Orchestrator.CreateReuseSession(context.Background(), onboarding.ReuseRequest{
		TenantID: d.relier.ID, InstitutionID: d.relier.InstitutionID, TransferID: d.transfer.TransferID,
		Subtype: onboarding.SubtypeLinkOnly, BlockID: &ownBlock, Principal: "prin_relier",
		CommandID: uuid.NewString()})
	if reasonOf(err) != onboarding.ReasonSubtypeMismatch {
		t.Errorf("a link-only session onboarded on a claims delivery: %v", err)
	}

	// And a link-only session may only name this institution's own ACTIVE block.
	issuersBlock := d.transfer.BlockID
	_, err = d.s.Orchestrator.CreateReuseSession(context.Background(), onboarding.ReuseRequest{
		TenantID: d.relier.ID, InstitutionID: d.relier.InstitutionID, TransferID: d.transfer.TransferID,
		Subtype: onboarding.SubtypeLinkOnly, BlockID: &issuersBlock, Principal: "prin_relier",
		CommandID: uuid.NewString()})
	if reasonOf(err) != onboarding.ReasonBlockNotLinkable && reasonOf(err) != onboarding.ReasonSubtypeMismatch {
		t.Errorf("a link-only session named another institution's block: %v", err)
	}

	// Another institution's delivery does not exist.
	other := d.s.RelyingTenant(t)
	_, err = d.s.Orchestrator.CreateReuseSession(context.Background(), onboarding.ReuseRequest{
		TenantID: other.ID, InstitutionID: other.InstitutionID, TransferID: d.transfer.TransferID,
		Subtype: onboarding.SubtypeClaims, Principal: "prin_other", CommandID: uuid.NewString()})
	if !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Errorf("another institution's delivery was refused with %v", err)
	}

	// A delivery the relier has not collected is not something to decide on.
	uncollected := d.s.Delivered(t, d.issuer, d.relier, "uncollected-"+uuid.NewString()[:8])
	_, err = d.s.Orchestrator.CreateReuseSession(context.Background(), onboarding.ReuseRequest{
		TenantID: d.relier.ID, InstitutionID: d.relier.InstitutionID, TransferID: uncollected.TransferID,
		Subtype: onboarding.SubtypeClaims, Principal: "prin_relier", CommandID: uuid.NewString()})
	if reasonOf(err) != onboarding.ReasonTransferNotDelivered {
		t.Errorf("an uncollected delivery was accepted: %v", err)
	}

	// One session per delivery: a second is refused, whatever the first decided.
	first, err := d.open(t, onboarding.SubtypeClaims)
	must(t, err)
	if _, err := d.open(t, onboarding.SubtypeClaims); reasonOf(err) != onboarding.ReasonAlreadyOnboarded {
		t.Errorf("a second session onboarded on one delivery: %v", err)
	}
	if first.SessionID == uuid.Nil {
		t.Error("the first session has no id")
	}
}

// An institution that has not said it onboards by reuse does not, and one the
// registry has suspended from relying cannot.
func TestReuseNeedsPermissionAndAPolicy(t *testing.T) {
	d := newDelivered(t)
	d.s.NoReuse(t, d.relier, "policy-v2.0.0")
	if _, err := d.open(t, onboarding.SubtypeClaims); reasonOf(err) != onboarding.ReasonNoReuseConfiguration {
		t.Errorf("a session opened under a policy with no reuse section: %v", err)
	}

	d.s.ReusePurposes(t, d.relier, "policy-v3.0.0", "ACCOUNT_OPENING")
	_, err := d.s.Pool.Exec(context.Background(),
		`UPDATE institutions SET can_rely = false WHERE institution_id = $1`, d.relier.InstitutionID)
	must(t, err)
	if _, err := d.open(t, onboarding.SubtypeClaims); reasonOf(err) != onboarding.ReasonInstitutionCannotRely {
		t.Errorf("an institution that may not rely opened a reuse session: %v", err)
	}
}

// The purpose the holder consented to must be one this institution onboards by
// reuse: a purpose the policy never named is not accepted by omission.
func TestAPurposeTheRelierDoesNotOnboardForIsRefused(t *testing.T) {
	d := newDelivered(t)
	// The delivery was for ACCOUNT_OPENING; this policy will only onboard for
	// something else.
	d.s.ReusePurposes(t, d.relier, "policy-v2.0.0", "INSURANCE_ONBOARDING")
	created, err := d.open(t, onboarding.SubtypeClaims)
	must(t, err)

	d.s.Drive(t, d.relier, created.SessionID)
	var result string
	var reasons []string
	must(t, d.s.Pool.QueryRow(context.Background(), `
		SELECT result, reason_codes FROM evidence
		 WHERE session_id = $1 AND evidence_type = 'CREDENTIAL_REUSE'`,
		created.SessionID).Scan(&result, &reasons))
	if result != "FAIL" || len(reasons) == 0 || reasons[0] != reuse.ReasonPurposeNotAccepted {
		t.Fatalf("the intake returned %s %v", result, reasons)
	}
	// A failed hard gate ends the session, unscored.
	var state, outcome, status string
	must(t, d.s.Pool.QueryRow(context.Background(), `
		SELECT s.state, d.outcome, r.status FROM verification_sessions s
		  JOIN decisions d ON d.session_id = s.session_id AND d.state = 'FINAL'
		  JOIN score_results r ON r.score_result_id = d.score_result_id
		 WHERE s.session_id = $1`, created.SessionID).Scan(&state, &outcome, &status))
	if outcome != "REJECTED" || status != "NOT_SCORED" {
		t.Fatalf("session %s decided %s on a %s score", state, outcome, status)
	}
}

// §24's cascade at intake time: a consent the holder withdrew no longer stands
// behind the delivery, even though the claims are already in the relier's
// custody. The relier does not get to onboard on it.
func TestAWithdrawnConsentStopsTheIntake(t *testing.T) {
	d := newDelivered(t)
	must(t, d.s.Deliveries.WithdrawConsent(context.Background(), d.transfer.Holder.Holder, uuid.NewString()))

	created, err := d.open(t, onboarding.SubtypeClaims)
	must(t, err)
	d.s.Drive(t, d.relier, created.SessionID)

	var result string
	var reasons []string
	var signals map[string]any
	must(t, d.s.Pool.QueryRow(context.Background(), `
		SELECT result, reason_codes, signals FROM evidence
		 WHERE session_id = $1 AND evidence_type = 'CREDENTIAL_REUSE'`,
		created.SessionID).Scan(&result, &reasons, &signals))
	if result != "FAIL" || len(reasons) == 0 || reasons[0] != reuse.ReasonNotRelianceable {
		t.Fatalf("the intake returned %s %v", result, reasons)
	}
	// The basis being gone is recorded as that, not as the platform declining
	// to hand the claims over: the relier can tell the two apart.
	if signals["standing"] != transfer.ReasonConsentWithdrawn {
		t.Fatalf("the refusal says %v", signals["standing"])
	}
}

// A session is judged under the policy it froze. A relier that narrows its
// reuse purposes after opening a session has not changed that session's rules:
// the decision names the version it ran under, and that version is what ran.
func TestAReuseSessionIsJudgedUnderThePolicyItFroze(t *testing.T) {
	d := newDelivered(t)
	created, err := d.open(t, onboarding.SubtypeClaims)
	must(t, err)
	d.s.ReusePurposes(t, d.relier, "policy-v9.0.0", "INSURANCE_ONBOARDING")

	d.s.Drive(t, d.relier, created.SessionID)
	var result, planVersion, policyVersion string
	must(t, d.s.Pool.QueryRow(context.Background(), `
		SELECT e.result, s.check_plan_version, dec.policy_version
		  FROM evidence e
		  JOIN verification_sessions s ON s.session_id = e.session_id
		  JOIN decisions dec ON dec.session_id = s.session_id AND dec.state = 'FINAL'
		 WHERE e.session_id = $1 AND e.evidence_type = 'CREDENTIAL_REUSE'`,
		created.SessionID).Scan(&result, &planVersion, &policyVersion))
	if result != "PASS" {
		t.Fatalf("the intake read the policy loaded now, not the session's: %s", result)
	}
	if planVersion != "policy-v1.0.0" || policyVersion != planVersion {
		t.Fatalf("the session froze %s and decided under %s", planVersion, policyVersion)
	}
}

// A check is about the delivery its session was opened on, and no other. A
// scheduled check that named a different delivery would let a relier onboard on
// one presentation with another's evidence, so the intake refuses to answer it
// at all rather than returning a finding about the wrong thing.
func TestTheIntakeAnswersOnlyForItsOwnSessionsDelivery(t *testing.T) {
	ctx := context.Background()
	d := newDelivered(t)
	created, err := d.open(t, onboarding.SubtypeClaims)
	must(t, err)
	elsewhere := d.s.Delivered(t, d.issuer, d.relier, "elsewhere-"+uuid.NewString()[:8])
	d.s.Retrieve(t, d.relier, elsewhere.TransferID)

	intake, err := reuse.NewIntake(d.s.Pool, d.s.Deliveries, snapshots{snap: d.s.Snapshot(t)}, d.s.Policies,
		"dev", "svc_checks")
	must(t, err)
	_, err = intake.Evaluate(ctx, verification.ProviderRequest{TenantID: d.relier.ID,
		InstitutionID: d.relier.InstitutionID, SessionID: created.SessionID, CheckID: uuid.Must(uuid.NewV7()),
		CheckType: verification.EvidenceCredentialReuse, SubjectRef: elsewhere.TransferID.String(), AttemptNo: 1})
	if err == nil {
		t.Fatal("the intake answered for another delivery")
	}
	// A permanent error: retrying a check that names the wrong delivery cannot
	// make it the right one.
	if !verification.IsPermanent(err) {
		t.Fatalf("the refusal is retryable: %v", err)
	}
}

// What the intake refuses that a working platform never produces. Each case is
// the real delivery with one thing changed, because a check nobody can reach is
// a check nobody has tested.
// T-TR-19 (F35): a delivery addressed to another institution cannot be replayed
// into this one's reuse intake.
func TestTheIntakeRefusesADeliveryThatIsNotItsOwn(t *testing.T) {
	ctx := context.Background()
	d := newDelivered(t)
	intake, err := reuse.NewIntake(d.s.Pool, d.s.Deliveries, snapshots{snap: d.s.Snapshot(t)}, d.s.Policies, "dev", "svc_checks")
	must(t, err)

	delivery, err := d.s.Deliveries.Retrieve(ctx, transfer.RetrieveInput{TenantID: d.relier.ID,
		InstitutionID: d.relier.InstitutionID, TransferID: d.transfer.TransferID, Principal: "prin_relier",
		CommandID: uuid.NewString()})
	must(t, err)
	standing, err := d.s.Deliveries.StandingFor(ctx, d.relier.InstitutionID, d.transfer.TransferID)
	must(t, err)
	snap := d.s.Snapshot(t)
	sound := reuse.CheckInput{Delivery: delivery, Standing: standing, Snapshot: snap,
		Audience: d.relier.InstitutionID, Purposes: []string{"ACCOUNT_OPENING"}}

	if f := intake.Check(sound); f.Result != verification.ResultPass {
		t.Fatalf("the delivery as it stands is %s %v", f.Result, f.ReasonCodes)
	}

	for _, tc := range []struct {
		why    string
		change func(*reuse.CheckInput)
		reason string
	}{
		{"another institution reads the receipt", func(in *reuse.CheckInput) {
			in.Audience = uuid.Must(uuid.NewV7())
		}, reuse.ReasonPresentationNotForUs},
		{"the presentation receipt is missing", func(in *reuse.CheckInput) {
			in.Delivery.PresentationReceipt.Signed = nil
		}, reuse.ReasonPresentationNotForUs},
		{"the presentation receipt is signed by something else", func(in *reuse.CheckInput) {
			in.Delivery.PresentationReceipt.Sig = "AAAA"
		}, reuse.ReasonPresentationNotForUs},
		{"a claim's salt is not a salt", func(in *reuse.CheckInput) {
			in.Delivery.Claims = append([]transfer.Claim(nil), in.Delivery.Claims...)
			in.Delivery.Claims[0].Salt = "AAAA"
		}, reuse.ReasonClaimsDoNotOpen},
		{"a claim's value is not the one committed to", func(in *reuse.CheckInput) {
			in.Delivery.Claims = append([]transfer.Claim(nil), in.Delivery.Claims...)
			in.Delivery.Claims[0].Value += "-altered"
		}, reuse.ReasonClaimsDoNotOpen},
		{"a claim the credential never committed to", func(in *reuse.CheckInput) {
			in.Delivery.Claims = append([]transfer.Claim(nil), in.Delivery.Claims...)
			in.Delivery.Claims[0].Name = "credit_score"
		}, reuse.ReasonClaimsDoNotOpen},
		{"no claim at all", func(in *reuse.CheckInput) {
			in.Delivery.Claims = nil
		}, reuse.ReasonNoClaimsDelivered},
		{"the credential's signature is not the issuer's", func(in *reuse.CheckInput) {
			in.Delivery.Credential.Sig = "AAAA"
		}, reuse.ReasonCredentialNotVerified},
		{"the purpose is not one this institution onboards for", func(in *reuse.CheckInput) {
			in.Purposes = []string{"INSURANCE_ONBOARDING"}
		}, reuse.ReasonPurposeNotAccepted},
	} {
		in := sound
		tc.change(&in)
		f := intake.Check(in)
		if f.Result != verification.ResultFail {
			t.Errorf("%s: %s", tc.why, f.Result)
			continue
		}
		if len(f.ReasonCodes) == 0 || f.ReasonCodes[0] != tc.reason {
			t.Errorf("%s: %v, want %s", tc.why, f.ReasonCodes, tc.reason)
		}
	}

	// A credential signed by a key the issuer has since declared compromised is
	// SUSPECT, and a relier does not build a customer on SUSPECT (HG-CRED-AUTH).
	key, err := trust.LoadKey(ctx, d.s.Pool, d.s.Registry.RegistryID(), d.issuer.CredentialKey.KeyID())
	must(t, err)
	must(t, d.s.Governance.DeclareKeyCompromise(ctx, trust.KeyCompromiseRequest{KeyID: key.KeyID,
		CompromisedSinceLogSeq: key.RegisteredLogSeq, Principal: "prin_gov", CommandID: uuid.NewString()}))
	_, _, err = d.s.Registry.IssueCheckpoint(ctx)
	must(t, err)
	// A verifier of its own, as the worker's next run has: one that has accepted
	// no earlier checkpoint, so the compromise is all it is judging on.
	after := d.s.Snapshot(t)
	later, err := reuse.NewIntake(d.s.Pool, d.s.Deliveries, snapshots{snap: after}, d.s.Policies, "dev", "svc_checks")
	must(t, err)
	suspect := sound
	suspect.Snapshot = after
	f := later.Check(suspect)
	if f.Result != verification.ResultFail || f.ReasonCodes[0] != reuse.ReasonCredentialNotVerified {
		t.Errorf("a suspect credential gave %s %v", f.Result, f.ReasonCodes)
	}
	if verdict := f.Signals["credential_verdict"]; verdict != string(verifier.Suspect) {
		t.Errorf("the compromise made the credential %v, not SUSPECT (%v)", verdict, f.Signals["credential_reasons"])
	}

	// A registry that cannot be read decides nothing: UNKNOWN, not FAIL.
	stale := sound
	stale.Snapshot = snapshot.Snapshot{}
	if f := intake.Check(stale); f.Result != verification.ResultUnknown {
		t.Errorf("an unusable snapshot gave %s %v", f.Result, f.ReasonCodes)
	}
}
