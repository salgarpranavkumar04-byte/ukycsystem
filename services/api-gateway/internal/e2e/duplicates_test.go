//go:build dev

package e2e_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/providers/standin"
)

// toIdentityChecks takes a fixture through the document and liveness stages and
// stops as the identity checks are scheduled, before any has run. Two sessions
// stopped here can then have their duplicate checks run before either is
// decided — the interleaving concurrent traffic produces.
func (e *env) toIdentityChecks(t *testing.T, fixture string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	created, err := e.orch.CreateSession(ctx, onboarding.CreateRequest{
		TenantID: e.tenantID, InstitutionID: e.instID, Subtype: "INITIAL", Principal: "prin_channel", CommandID: uuid.NewString(),
	})
	must(t, err)
	grant, err := e.consents.Grant(ctx, consent.GrantRequest{
		TenantID: e.tenantID, InstitutionID: e.instID, SessionID: created.SessionID, Type: consent.TypeSourceDocumentFetch,
		TextVersion: "doc-fetch-v1", Principal: "prin_channel", ValidUntil: time.Now().Add(time.Hour), CommandID: uuid.NewString(),
	})
	must(t, err)
	doc, err := e.source.Fetch(ctx, "consent-"+grant.String(), fixture, "DRIVING_LICENCE")
	must(t, err)
	_, err = e.records.Receive(ctx, ovd.ReceiveRequest{
		TenantID: e.tenantID, InstitutionID: e.instID, SessionID: created.SessionID,
		SourceRef: "digilocker-" + uuid.NewString(), SourceProviderClass: verification.ClassStandIn,
		DocumentIssuerID: standinIssuerID, Document: doc, CommandID: uuid.NewString(),
	})
	must(t, err)
	if step := e.drive(t, created.SessionID); step.Waiting != onboarding.WaitingForCapture {
		t.Fatalf("%s's document stage ended %s waiting for %q", fixture, step.To, step.Waiting)
	}
	_, err = e.orch.SubmitCapture(ctx, e.tenantID, created.SessionID, standin.CaptureSubject(fixture, uuid.Must(uuid.NewV7())))
	must(t, err)
	for range 20 {
		if e.state(t, created.SessionID) == "IDENTITY_PENDING" {
			return created.SessionID
		}
		e.runChecks(t, created.SessionID)
		_, err := e.orch.Advance(ctx, e.tenantID, created.SessionID)
		must(t, err)
	}
	t.Fatalf("%s never reached the identity stage", fixture)
	return uuid.Nil
}

func (e *env) runChecks(t *testing.T, session uuid.UUID) {
	t.Helper()
	outstanding, err := verification.OutstandingChecks(context.Background(), e.pool, e.tenantID, session)
	must(t, err)
	for _, ref := range outstanding {
		must(t, e.worker.Run(context.Background(), ref))
	}
}

func (e *env) state(t *testing.T, session uuid.UUID) string {
	t.Helper()
	var s string
	must(t, e.pool.QueryRow(context.Background(), `SELECT state FROM verification_sessions WHERE session_id = $1`, session).Scan(&s))
	return s
}

func (e *env) resolve(session uuid.UUID, outcome policy.Outcome) (onboarding.Step, error) {
	return e.orch.ResolveReview(context.Background(), onboarding.ResolveRequest{
		TenantID: e.tenantID, SessionID: session, Outcome: outcome, ReasonCodes: []string{"REVIEWED"},
		ReviewerID: "prin_reviewer", CommandID: uuid.NewString(),
	})
}

func (e *env) reasons(t *testing.T, session uuid.UUID) []string {
	t.Helper()
	d, err := policy.Current(context.Background(), e.pool, e.tenantID, session)
	must(t, err)
	return d.Decision.ReasonCodes
}

// Two onboardings of one person at one institution, their duplicate checks run
// before either is decided (T-FR-05, concurrent variant). One is verified; the
// other goes to review as a concurrent duplicate. Before the subject
// reservation, both checks passed, both were decided VERIFIED, and the second
// was left in DECISION_MADE for good (system run, 2026-09-18).
func TestTwoOnboardingsOfOnePersonAtOnceVerifyOnlyOne(t *testing.T) {
	e := newEnv(t, "dev")
	a := e.toIdentityChecks(t, "fx-pass-001")
	b := e.toIdentityChecks(t, "fx-pass-001")
	e.runChecks(t, a)
	e.runChecks(t, b)

	if got := e.drive(t, a); got.To != "VERIFIED" {
		t.Fatalf("the first session ended %s", got.To)
	}
	if got := e.drive(t, b); got.To != "MANUAL_REVIEW" {
		t.Fatalf("the second session ended %s, want MANUAL_REVIEW", got.To)
	}
	if r := e.reasons(t, b); !slices.Contains(r, policy.ReasonDuplicateBlockFound) ||
		!slices.Contains(r, string(identityblock.DuplicateConcurrent)) {
		t.Fatalf("the duplicate's decision says %v", r)
	}
	if n := e.count(t, `SELECT count(*) FROM verification_sessions WHERE tenant_id = $1 AND state = 'DECISION_MADE'`, e.tenantID); n != 0 {
		t.Fatalf("%d sessions are stuck in DECISION_MADE", n)
	}

	// A reviewer cannot verify the second while the first holds the person;
	// they can reject it, which gives its block back.
	if _, err := e.resolve(b, policy.OutcomeVerified); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("verifying the duplicate: %v, want PRECONDITION_FAILED", err)
	}
	if got, err := e.resolve(b, policy.OutcomeRejected); err != nil || got.To != "REJECTED" {
		t.Fatalf("rejecting the duplicate: %v, %v", got, err)
	}
	if n := e.count(t, `SELECT count(*) FROM identity_blocks WHERE tenant_id = $1 AND state = 'ACTIVE'`, e.tenantID); n != 1 {
		t.Fatalf("%d ACTIVE blocks, want one person, one block", n)
	}
}

// A duplicate held only by another session still under review can be verified
// once that session is rejected: the reservation is released with the block,
// and the reviewer's VERIFIED takes it.
func TestADuplicateCanBeVerifiedOnceTheHolderIsRejected(t *testing.T) {
	e := newEnv(t, "dev")
	a := e.toIdentityChecks(t, "fx-sanctions-010")
	b := e.toIdentityChecks(t, "fx-sanctions-010")
	e.runChecks(t, a)
	e.runChecks(t, b)
	if got := e.drive(t, a); got.To != "MANUAL_REVIEW" {
		t.Fatalf("the holder ended %s", got.To)
	}
	if got := e.drive(t, b); got.To != "MANUAL_REVIEW" {
		t.Fatalf("the duplicate ended %s", got.To)
	}
	if r := e.reasons(t, b); !slices.Contains(r, string(identityblock.DuplicateConcurrent)) {
		t.Fatalf("the duplicate's decision says %v", r)
	}

	if got, err := e.resolve(a, policy.OutcomeRejected); err != nil || got.To != "REJECTED" {
		t.Fatalf("rejecting the holder: %v, %v", got, err)
	}
	got, err := e.resolve(b, policy.OutcomeVerified)
	if err != nil || got.To != "VERIFIED" {
		t.Fatalf("verifying the duplicate after the holder was rejected: %v, %v", got, err)
	}
}

// A policy that does not run the duplicate check still cannot verify one
// person twice: the session reserves its person immediately before deciding,
// and a conflict there is decided as a duplicate — under review, since this
// policy configures no duplicate rule. Before, the second session was decided
// VERIFIED and could never be activated.
func TestWithoutADuplicateCheckThePersonIsStillReservedBeforeDeciding(t *testing.T) {
	e := newEnvWithPolicy(t, "dev", policyWithoutDuplicateCheck)
	if r := e.onboard(t, "fx-pass-001"); r.final.To != "VERIFIED" {
		t.Fatalf("the first onboarding ended %s", r.final.To)
	}
	second := e.onboard(t, "fx-pass-001")
	if second.final.To != "MANUAL_REVIEW" {
		t.Fatalf("the second onboarding of the same person ended %s", second.final.To)
	}
	r := second.decision.Decision.ReasonCodes
	if !slices.Contains(r, policy.ReasonDuplicateBlockFound) || !slices.Contains(r, string(identityblock.DuplicateExisting)) {
		t.Fatalf("the decision says %v", r)
	}
	if n := e.count(t, `SELECT count(*) FROM evidence WHERE session_id = $1 AND evidence_type = 'DUPLICATE_CHECK'`, second.created.SessionID); n != 0 {
		t.Fatalf("a duplicate check ran (%d); this test is about a policy without one", n)
	}
}

const policyWithoutDuplicateCheck = `policy_version: policy-v1.0.0
institution_id: %s
environment: dev
onboarding:
  initial:
    gates: [HG-DOC-SIG, HG-DOC-INT, HG-DOC-EXP, HG-LIVE-INIT, HG-IDMATCH, HG-CAPTURE, HG-PROV, HG-FRESH]
    required_checks: [DOCUMENT_SOURCE_SIGNATURE, DOCUMENT_INTEGRITY, DOCUMENT_EXPIRY, LIVENESS, IDENTITY_MATCH]
    optional_checks: [BIOMETRIC_AUTH, SANCTIONS_SCREENING]
    attempt_caps: { default: 3 }
    insufficient_evidence:
      default: MANUAL_REVIEW
      LOW_QUALITY: REJECTED
    rules:
      sanctions_hit: MANUAL_REVIEW
    scoring: { model_version: score-stub-v0, use_score: false }
    manual_review: { sla_hours: 72, four_eyes: true }
`
