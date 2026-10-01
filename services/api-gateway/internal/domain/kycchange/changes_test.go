package kycchange_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/kycchange"
	"ukyc/services/api-gateway/internal/testenv"
)

// changeTopics are the topics the change consumer handles, and so the ones a
// redelivery must leave settled.
var changeTopics = []string{kycchange.SessionTopic, kycchange.BlockTopic, kycchange.JobTopic,
	kycchange.CredentialTopic}

// changing is an institution with a verified customer of its own, ready to
// record that something about them has changed.
type changing struct {
	s      *testenv.Stack
	tenant testenv.Tenant
	person string
	block  uuid.UUID
}

func newChanging(t *testing.T) changing {
	t.Helper()
	s := testenv.New(t)
	tn := s.Tenant(t)
	person := "changed-" + uuid.NewString()[:8]
	_, block := s.Verified(t, tn, person)
	return changing{s: s, tenant: tn, person: person, block: block}
}

func (c changing) detect(t *testing.T, changeType string, claims ...string) (kycchange.Change, error) {
	t.Helper()
	ch, err := c.s.Changes.Detect(context.Background(), kycchange.DetectRequest{
		TenantID: c.tenant.ID, InstitutionID: c.tenant.InstitutionID, BlockID: c.block,
		Source: kycchange.SourceCustomerRequest, ChangeType: changeType, Claims: claims,
		Principal: "prin_bank", CommandID: uuid.NewString(),
	})
	if err != nil {
		return kycchange.Change{}, err
	}
	return c.s.Changes.Advance(context.Background(), c.tenant.ID, ch.ChangeID)
}

// The ordinary path as far as the issuer's own record goes: the institution
// records the change, its policy allows it, and a CDD refresh of the customer
// is opened to re-verify what changed. Nothing about the customer has moved
// yet — a change is not an edit.
func TestAChangeOpensItsOwnReverification(t *testing.T) {
	ctx := context.Background()
	c := newChanging(t)

	ch, err := c.detect(t, "ADDRESS_CHANGE", "address")
	must(t, err)
	if ch.State != kycchange.StateReverificationPend {
		t.Fatalf("the change is %s, with reason %q", ch.State, ch.Reason)
	}
	if ch.Seq != 1 || ch.Source != kycchange.SourceCustomerRequest {
		t.Errorf("change %d from %s", ch.Seq, ch.Source)
	}
	if ch.SessionID == nil {
		t.Fatal("the change opened no re-verification")
	}
	var sessionType, subtype, state string
	var blockID uuid.UUID
	must(t, c.s.Pool.QueryRow(ctx, `
		SELECT session_type, subtype, state, block_id FROM verification_sessions WHERE session_id = $1`,
		*ch.SessionID).Scan(&sessionType, &subtype, &state, &blockID))
	if sessionType != "ONBOARDING_FULL" || subtype != "CDD_REFRESH" || blockID != c.block {
		t.Errorf("the change opened a %s/%s session on block %s", sessionType, subtype, blockID)
	}

	// The block is exactly as it was: a change that has only been recorded has
	// changed nothing about the customer.
	var version int
	var blockState string
	must(t, c.s.Pool.QueryRow(ctx, `SELECT current_version_no, state FROM identity_blocks WHERE block_id = $1`,
		c.block).Scan(&version, &blockState))
	if version != 1 || blockState != "ACTIVE" {
		t.Errorf("the block is at version %d, %s", version, blockState)
	}
}

// T-KC-16: one open change per block. The second request is refused, and the
// refusal is a conflict the institution can act on rather than a second record
// deciding on what the first has not yet done.
func TestASecondOpenChangeIsRefused(t *testing.T) {
	c := newChanging(t)

	first, err := c.detect(t, "ADDRESS_CHANGE", "address")
	must(t, err)
	_, err = c.detect(t, "NAME_CHANGE", "legal_name")
	if err == nil {
		t.Fatal("a second change was opened while one was open")
	}
	if !strings.Contains(err.Error(), kycchange.ReasonChangeInProgress) {
		t.Errorf("the refusal was %v", err)
	}

	// The first change is untouched by the attempt.
	again, err := c.s.Changes.Read(context.Background(), c.tenant.ID, first.ChangeID)
	must(t, err)
	if again.State != first.State {
		t.Errorf("the open change moved to %s", again.State)
	}
}

// A change the institution's own policy does not allow ends at CHANGE_REJECTED
// with the reason on the record — and the block is untouched. A refusal is an
// end, not an error: nothing about the customer changed.
func TestAChangeThePolicyDoesNotAllowIsRejected(t *testing.T) {
	for _, tc := range []struct {
		name       string
		changeType string
		claims     []string
		reason     string
	}{
		{"an unlisted type", "MARITAL_STATUS_CHANGE", []string{"address"}, kycchange.ReasonChangeNotAllowed},
		{"a claim outside its type", "ADDRESS_CHANGE", []string{"legal_name"}, kycchange.ReasonChangeNotAllowed},
		{"one allowed claim and one not", "ADDRESS_CHANGE", []string{"address", "legal_name"}, kycchange.ReasonChangeNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newChanging(t)
			ch, err := c.detect(t, tc.changeType, tc.claims...)
			must(t, err)
			if ch.State != kycchange.StateRejected || ch.Reason != tc.reason {
				t.Fatalf("the change is %s (%s)", ch.State, ch.Reason)
			}
			if ch.SessionID != nil {
				t.Error("a refused change opened a re-verification")
			}
			// And the block is free for the next change, because this one ended.
			next, err := c.detect(t, "ADDRESS_CHANGE", "address")
			must(t, err)
			if next.Seq != 2 {
				t.Errorf("the next change took place %d", next.Seq)
			}
		})
	}
}

// A customer whose verified details change every other day is a signal about
// the customer, not a workflow to keep running.
func TestChangesAreRateLimited(t *testing.T) {
	ctx := context.Background()
	c := newChanging(t)
	// The test policy allows five changes per block in thirty days.
	for i := 1; i <= 5; i++ {
		ch, err := c.detect(t, "ADDRESS_CHANGE", "address")
		must(t, err)
		if ch.State != kycchange.StateReverificationPend {
			t.Fatalf("change %d is %s (%s)", i, ch.State, ch.Reason)
		}
		// End it, so the next one is not refused for being concurrent.
		_, err = c.s.Pool.Exec(ctx, `
			UPDATE kyc_changes SET state = 'REVERIFICATION_FAILED', version = version + 1 WHERE change_id = $1`,
			ch.ChangeID)
		must(t, err)
	}
	sixth, err := c.detect(t, "ADDRESS_CHANGE", "address")
	must(t, err)
	if sixth.State != kycchange.StateRejected || sixth.Reason != kycchange.ReasonChangeRateLimited {
		t.Fatalf("the sixth change is %s (%s)", sixth.State, sixth.Reason)
	}
}

// The re-verification decides, and the change follows it. A session that
// verified appends the block's next version and the change records what it
// changed; with no credential of the block to contradict, the change is
// complete and nothing propagates.
func TestAVerifiedReverificationVersionsTheBlock(t *testing.T) {
	ctx := context.Background()
	c := newChanging(t)
	ch, err := c.detect(t, "ADDRESS_CHANGE", "address")
	must(t, err)

	must(t, c.s.RunSession(t, c.tenant, c.person, *ch.SessionID))
	c.s.Follow(t, c.tenant.ID)

	ch, err = c.s.Changes.Read(ctx, c.tenant.ID, ch.ChangeID)
	must(t, err)
	if ch.State != kycchange.StateNoReissuance {
		t.Fatalf("the change is %s (%s)", ch.State, ch.Reason)
	}
	if ch.VersionNo == nil || *ch.VersionNo != 2 {
		t.Fatalf("the change recorded version %v", ch.VersionNo)
	}
	var current int
	must(t, c.s.Pool.QueryRow(ctx, `SELECT current_version_no FROM identity_blocks WHERE block_id = $1`,
		c.block).Scan(&current))
	if current != 2 {
		t.Errorf("the block is at version %d", current)
	}

	// Version 1 is exactly as it was written: a change appends, and never
	// rewrites what an earlier decision was made on.
	var claims []string
	var source uuid.UUID
	must(t, c.s.Pool.QueryRow(ctx, `
		SELECT claim_names, source_session_id FROM identity_block_versions WHERE block_id = $1 AND version_no = 1`,
		c.block).Scan(&claims, &source))
	if len(claims) == 0 || source == *ch.SessionID {
		t.Error("version 1 no longer says what it said")
	}
	// And the block is free for the next change.
	next, err := c.detect(t, "ADDRESS_CHANGE", "address")
	must(t, err)
	if next.Seq != 2 {
		t.Errorf("the next change took place %d", next.Seq)
	}
}

// A re-verification that does not verify is an end of its own, and the block is
// left exactly as it was. The institution may open a new change; this one is
// the record that the customer's claim was not established.
func TestAFailedReverificationEndsTheChange(t *testing.T) {
	ctx := context.Background()
	c := newChanging(t)
	ch, err := c.detect(t, "ADDRESS_CHANGE", "address")
	must(t, err)

	_, err = c.s.Orchestrator.Cancel(ctx, c.tenant.ID, *ch.SessionID, "prin_bank")
	must(t, err)
	c.s.Follow(t, c.tenant.ID)

	ch, err = c.s.Changes.Read(ctx, c.tenant.ID, ch.ChangeID)
	must(t, err)
	if ch.State != kycchange.StateReverificationFail || ch.Reason != kycchange.ReasonSessionNotVerified {
		t.Fatalf("the change is %s (%s)", ch.State, ch.Reason)
	}
	var version int
	must(t, c.s.Pool.QueryRow(ctx, `SELECT current_version_no FROM identity_blocks WHERE block_id = $1`,
		c.block).Scan(&version))
	if version != 1 {
		t.Errorf("the block moved to version %d though nothing was verified", version)
	}
}

// A change needs a block of this institution's own, in a state that can take a
// new version.
func TestAChangeNeedsAnActiveBlockOfItsOwn(t *testing.T) {
	ctx := context.Background()
	c := newChanging(t)
	other := c.s.Tenant(t)

	_, err := c.s.Changes.Detect(ctx, kycchange.DetectRequest{
		TenantID: other.ID, InstitutionID: other.InstitutionID, BlockID: c.block,
		Source: kycchange.SourceCustomerRequest, ChangeType: "ADDRESS_CHANGE", Claims: []string{"address"},
		Principal: "prin_other", CommandID: uuid.NewString(),
	})
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("another institution's block answered %v", err)
	}

	must(t, c.s.Blocks.Suspend(ctx, identityblock.LifecycleRequest{
		TenantID: c.tenant.ID, InstitutionID: c.tenant.InstitutionID, BlockID: c.block,
		Principal: "prin_bank", ReasonCode: "BLOCK_UNDER_REVIEW", CommandID: uuid.NewString(),
	}))
	_, err = c.detect(t, "ADDRESS_CHANGE", "address")
	if err == nil || !strings.Contains(err.Error(), kycchange.ReasonBlockNotActive) {
		t.Errorf("a suspended block took a change: %v", err)
	}
}

// A change names the claims it changes. One that names none could not say what
// was re-verified, or what any successor credential would be about.
func TestAChangeNamesTheClaimsItChanges(t *testing.T) {
	c := newChanging(t)
	_, err := c.detect(t, "ADDRESS_CHANGE")
	if err == nil || !strings.Contains(err.Error(), kycchange.ReasonNoClaimsNamed) {
		t.Fatalf("a change with no claims was recorded: %v", err)
	}
}

// Two requests for one block at once: the block's own lock orders them, so the
// second is told its own institution already has a change open — a conflict it
// can act on, rather than a collision on a sequence number.
func TestTwoChangesAtOnceLeaveOneOpen(t *testing.T) {
	ctx := context.Background()
	c := newChanging(t)

	type result struct {
		ch  kycchange.Change
		err error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			ch, err := c.s.Changes.Detect(ctx, kycchange.DetectRequest{
				TenantID: c.tenant.ID, InstitutionID: c.tenant.InstitutionID, BlockID: c.block,
				Source: kycchange.SourceCustomerRequest, ChangeType: "ADDRESS_CHANGE", Claims: []string{"address"},
				Principal: "prin_bank", CommandID: uuid.NewString(),
			})
			results <- result{ch, err}
		}()
	}
	opened, refused := 0, 0
	for range 2 {
		r := <-results
		switch {
		case r.err == nil:
			opened++
		case strings.Contains(r.err.Error(), kycchange.ReasonChangeInProgress):
			refused++
		default:
			t.Errorf("the second request answered %v", r.err)
		}
	}
	if opened != 1 || refused != 1 {
		t.Fatalf("%d opened and %d refused", opened, refused)
	}
	var changes int
	must(t, c.s.Pool.QueryRow(ctx, `SELECT count(*) FROM kyc_changes WHERE block_id = $1`, c.block).Scan(&changes))
	if changes != 1 {
		t.Errorf("the block has %d changes", changes)
	}
}

// The re-verification is opened by the service, on the change's own block, and
// the session says so: a refresh nobody can account for is a refresh nobody
// asked for.
func TestTheReverificationSaysWhoOpenedIt(t *testing.T) {
	ctx := context.Background()
	c := newChanging(t)
	ch, err := c.detect(t, "ADDRESS_CHANGE", "address")
	must(t, err)

	var createdBy string
	must(t, c.s.Pool.QueryRow(ctx, `SELECT created_by FROM verification_sessions WHERE session_id = $1`,
		*ch.SessionID).Scan(&createdBy))
	if createdBy != "SYS:svc_change" {
		t.Errorf("the refresh was opened by %q", createdBy)
	}
}

// Messages are delivered at least once. A session's end delivered twice moves
// the change once: the second delivery finds a change that has moved on, and
// leaves it alone.
func TestARedeliveredSessionEventChangesNothing(t *testing.T) {
	ctx := context.Background()
	c := newChanging(t)
	ch, err := c.detect(t, "ADDRESS_CHANGE", "address")
	must(t, err)
	must(t, c.s.RunSession(t, c.tenant, c.person, *ch.SessionID))
	c.s.Follow(t, c.tenant.ID)

	after, err := c.s.Changes.Read(ctx, c.tenant.ID, ch.ChangeID)
	must(t, err)

	// Every message this institution has published, delivered again.
	_, err = c.s.Pool.Exec(ctx, `UPDATE outbox SET published_at = NULL, attempts = 0 WHERE tenant_id = $1`, c.tenant.ID)
	must(t, err)
	c.s.Follow(t, c.tenant.ID)

	again, err := c.s.Changes.Read(ctx, c.tenant.ID, ch.ChangeID)
	must(t, err)
	if again.State != after.State || again.Version != after.Version {
		t.Fatalf("the redelivery moved the change from %s (v%d) to %s (v%d)",
			after.State, after.Version, again.State, again.Version)
	}
	// And it was handled rather than merely refused. A redelivery the consumer
	// cannot handle is an error: the message is left unpublished, retried with
	// a backoff and eventually dead-lettered, which is an operator's problem
	// rather than the ordinary cost of at-least-once delivery.
	var unsettled int
	must(t, c.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM outbox
		 WHERE tenant_id = $1 AND topic = ANY($2) AND created_at >= $3 AND published_at IS NULL`,
		c.tenant.ID, changeTopics, c.s.StartedAt()).Scan(&unsettled))
	if unsettled != 0 {
		t.Errorf("%d of the change's own messages were left unhandled by the redelivery", unsettled)
	}
	var dead int
	must(t, c.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM outbox_dead_letters WHERE tenant_id = $1 AND topic = ANY($2)`,
		c.tenant.ID, changeTopics).Scan(&dead))
	if dead != 0 {
		t.Errorf("%d of the change's own messages were dead-lettered", dead)
	}
}

// What a change means for what the institution signed. A refresh that found
// nothing different leaves every credential still true, so the change is
// complete; one that changed the identity itself does not, and the change waits
// for its successor.
func TestWhetherACredentialIsTouchedDecidesTheEnd(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		// refreshAs is the person the re-verification's document is about: the
		// same one, or another, which is a different identity claim.
		refreshAs         func(person string) string
		changeType, claim string
		want              kycchange.State
		material          bool
		// credential is the predecessor's status once the version is appended:
		// a material change contradicts it at once (§D.3), and a non-material
		// one leaves it true until its successor exists.
		credential string
	}{
		{"nothing about the customer differs", func(p string) string { return p },
			"ADDRESS_CHANGE", "address", kycchange.StateNoReissuance, false, "ACTIVE"},
		{"the identity itself is different", func(string) string { return "renamed-" + uuid.NewString()[:8] },
			"NAME_CHANGE", "legal_name", kycchange.StateReissuancePending, true, "REVOKED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testenv.New(t)
			agents := s.Issuing(t)
			issuer := s.IssuingTenant(t, false)
			agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
			person := "signed-" + uuid.NewString()[:8]
			credentialID, block := s.Issued(t, issuer, person)

			ch, err := s.Changes.Detect(ctx, kycchange.DetectRequest{
				TenantID: issuer.ID, InstitutionID: issuer.InstitutionID, BlockID: block,
				Source: kycchange.SourceCustomerRequest, ChangeType: tc.changeType, Claims: []string{tc.claim},
				Principal: "prin_bank", CommandID: uuid.NewString(),
			})
			must(t, err)
			ch, err = s.Changes.Advance(ctx, issuer.ID, ch.ChangeID)
			must(t, err)
			must(t, s.RunSession(t, issuer.Tenant, tc.refreshAs(person), *ch.SessionID))
			s.Follow(t, issuer.ID)

			ch, err = s.Changes.Read(ctx, issuer.ID, ch.ChangeID)
			must(t, err)
			if ch.State != tc.want || ch.Material != tc.material {
				t.Fatalf("the change is %s, material=%v (%s)", ch.State, ch.Material, ch.Reason)
			}
			// The credential itself is never edited: its status moves, and its
			// successor will be a new credential. What it stated stays stated.
			var state string
			var supersedes *uuid.UUID
			var signed []byte
			must(t, s.Pool.QueryRow(ctx, `SELECT state, supersedes, signed_bytes FROM credentials WHERE credential_id = $1`,
				credentialID).Scan(&state, &supersedes, &signed))
			if state != tc.credential || supersedes != nil {
				t.Errorf("the credential is %s, superseding %v", state, supersedes)
			}
			if len(signed) == 0 {
				t.Error("the credential's signed bytes were rewritten")
			}
		})
	}
}

// A material change re-issues whatever the block had signed, even when the
// credential does not state the claim that changed: what changed is who the
// customer is, not one field of them (§D.3). Here the customer's primary
// identity document is replaced, and the credential states only a subject.
func TestAMaterialChangeTouchesEveryCredential(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	person := "redocumented-" + uuid.NewString()[:8]
	credentialID, block := s.Issued(t, issuer, person)

	ch, err := s.Changes.Detect(ctx, kycchange.DetectRequest{
		TenantID: issuer.ID, InstitutionID: issuer.InstitutionID, BlockID: block,
		Source: kycchange.SourceSourceRevoked, ChangeType: "DOCUMENT_CHANGE", Claims: []string{"primary_ovd"},
		Principal: "prin_bank", CommandID: uuid.NewString(),
	})
	must(t, err)
	ch, err = s.Changes.Advance(ctx, issuer.ID, ch.ChangeID)
	must(t, err)
	// The same person, a different kind of document: the identity document
	// changed, and the subject did not.
	must(t, s.RunSession(t, issuer.Tenant, person, *ch.SessionID, testenv.OfType("PAN")))
	s.Follow(t, issuer.ID)

	ch, err = s.Changes.Read(ctx, issuer.ID, ch.ChangeID)
	must(t, err)
	if !ch.Material {
		t.Fatalf("replacing the identity document was not material: %v", ch.ChangedClaims)
	}
	// The credential states a subject, which did not change — and it is still
	// re-issued, because the identity behind it did.
	var signed []byte
	must(t, s.Pool.QueryRow(ctx, `SELECT signed_bytes FROM credentials WHERE credential_id = $1`,
		credentialID).Scan(&signed))
	for _, claim := range ch.ChangedClaims {
		if strings.Contains(string(signed), `"name":"`+claim+`"`) {
			t.Fatalf("the credential states %s, so this proves nothing", claim)
		}
	}
	if ch.State != kycchange.StateReissuancePending {
		t.Fatalf("the change is %s (%s)", ch.State, ch.Reason)
	}
}

// An institution that cannot re-verify cannot change: a change under a policy
// with no CDD refresh is refused with its reason, rather than opened and left
// waiting for a session that will never exist.
func TestAChangeNeedsARefreshToVerifyIt(t *testing.T) {
	c := newChanging(t)
	c.s.NoRefresh(t, c.tenant, "policy-v2.0.0")

	ch, err := c.detect(t, "ADDRESS_CHANGE", "address")
	must(t, err)
	if ch.State != kycchange.StateRejected || ch.Reason != kycchange.ReasonChangeNotAllowed {
		t.Fatalf("the change is %s (%s)", ch.State, ch.Reason)
	}
	if ch.SessionID != nil {
		t.Error("a change with nothing to verify it opened a session")
	}
}
