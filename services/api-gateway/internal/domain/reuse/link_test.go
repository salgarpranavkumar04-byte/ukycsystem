package reuse_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/testenv"
)

// linked is a relier that has onboarded a customer by reuse: a block of its own
// and one link to the lineage it relied on.
type linked struct {
	delivered
	person       string
	session      uuid.UUID
	block        uuid.UUID
	linkID       uuid.UUID
	credentialID uuid.UUID
}

func newLinked(t *testing.T) linked {
	t.Helper()
	d := newDelivered(t)
	created, err := d.open(t, onboarding.SubtypeClaims)
	must(t, err)
	d.s.Drive(t, d.relier, created.SessionID)
	l := linked{delivered: d, person: d.person, session: created.SessionID, block: created.BlockID,
		credentialID: d.transfer.CredentialID}
	must(t, d.s.Pool.QueryRow(context.Background(),
		`SELECT link_id FROM reliance_links WHERE relier_block_id = $1`, created.BlockID).Scan(&l.linkID))
	return l
}

// links again presents the same credential to the same relier, link-only, and
// onboards on it: the second and later presentations of one relationship.
func (l linked) again(t *testing.T) uuid.UUID {
	t.Helper()
	again := l.s.Presented(t, l.issuer, l.relier, l.credentialID, l.transfer.BlockID, l.person,
		func(in *transfer.RequestInput) {
			in.LinkOnly, in.Claims, in.Purpose = true, nil, "LINK_EXISTING_RELATIONSHIP"
		})
	l.s.Retrieve(t, l.relier, again.TransferID)
	created, err := l.s.Orchestrator.CreateReuseSession(context.Background(), onboarding.ReuseRequest{
		TenantID: l.relier.ID, InstitutionID: l.relier.InstitutionID, TransferID: again.TransferID,
		Subtype: onboarding.SubtypeLinkOnly, BlockID: &l.block, Principal: "prin_relier", CommandID: uuid.NewString()})
	must(t, err)
	return created.SessionID
}

// T-GR-03: what a verified reuse session leaves in the relier's graph. One
// link, its whole provenance, and the platform's own mapping — and nothing of
// the issuer's records anywhere in it.
func TestAVerifiedReuseLeavesOneLinkWithItsProvenance(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)

	var (
		state, linkType, purpose, upstream, holderAssurance string
		relier, issuer, block                               uuid.UUID
		ref                                                 []byte
		validUntil                                          time.Time
	)
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT state, link_type, purpose_code, upstream_assurance, holder_verification_assurance,
		       relier_institution_id, issuer_institution_id, relier_block_id, issuer_lineage_ref, reliance_valid_until
		  FROM reliance_links WHERE link_id = $1`, l.linkID).Scan(&state, &linkType, &purpose, &upstream,
		&holderAssurance, &relier, &issuer, &block, &ref, &validUntil))
	if state != string(reliance.StateActive) || linkType != reliance.TypeCredentialReliance {
		t.Fatalf("a %s %s link", state, linkType)
	}
	if purpose != "ACCOUNT_OPENING" || relier != l.relier.InstitutionID || issuer != l.issuer.InstitutionID ||
		block != l.block {
		t.Fatalf("link for %s, purpose %s, relier %s, issuer %s", block, purpose, relier, issuer)
	}
	if upstream == "" || !strings.Contains(holderAssurance, "STAND_IN") {
		t.Fatalf("assurance %q / %q", upstream, holderAssurance)
	}
	if len(ref) != 32 {
		t.Fatalf("the lineage reference is %d bytes", len(ref))
	}

	// The reliance runs exactly as long as the credential it rests on (§9.2).
	var credentialValidUntil string
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT signals->>'credential_valid_until' FROM evidence
		 WHERE session_id = $1 AND evidence_type = 'CREDENTIAL_REUSE'`, l.session).Scan(&credentialValidUntil))
	want, err := time.Parse(time.RFC3339, credentialValidUntil)
	must(t, err)
	if !validUntil.Equal(want) {
		t.Fatalf("reliance until %s, credential until %s", validUntil, want)
	}

	// Its provenance: one basis, naming everything the reliance rests on.
	var (
		basis                                   int
		transferID, reuseSession, decision      uuid.UUID
		consent, authorization                  uuid.UUID
		authenticity, validity, live, match, re uuid.UUID
		claims                                  []string
	)
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT count(*) OVER (), transfer_session_id, reuse_session_id, decision_id, consent_id, authorization_id,
		       authenticity_evidence_id, validity_evidence_id, liveness_evidence_id, holder_match_evidence_id,
		       reuse_evidence_id, disclosed_claims
		  FROM reliance_link_basis WHERE link_id = $1`, l.linkID).Scan(&basis, &transferID, &reuseSession, &decision,
		&consent, &authorization, &authenticity, &validity, &live, &match, &re, &claims))
	if basis != 1 || transferID != l.transfer.TransferID || reuseSession != l.session {
		t.Fatalf("%d basis rows, for transfer %s and session %s", basis, transferID, reuseSession)
	}
	for name, id := range map[string]uuid.UUID{"decision": decision, "consent": consent,
		"authorization": authorization, "authenticity": authenticity, "validity": validity, "liveness": live,
		"holder match": match, "reuse": re} {
		if id == uuid.Nil {
			t.Errorf("the basis names no %s", name)
		}
	}
	if len(claims) == 0 {
		t.Error("the basis records no disclosed claims")
	}

	// The router's mapping, in the platform's tenant and nobody else's.
	var routeTenant uuid.UUID
	var active bool
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT tenant_id, active FROM reliance_routes WHERE issuer_lineage_ref = $1 AND link_id = $2`,
		ref, l.linkID).Scan(&routeTenant, &active))
	if routeTenant != l.relier.ID || !active {
		t.Fatalf("the mapping is %s, active %v", routeTenant, active)
	}

	// Accounted for in the relier's chain, and the mapping in the platform's.
	if n := l.audits(t, l.relier.ID, "RELIANCE_LINK_CREATED"); n != 1 {
		t.Errorf("%d link-created records in the relier's chain", n)
	}
	// The platform's chain is one chain for the whole deployment, so this counts
	// the records about this link and not another test's.
	if n := l.audits(t, l.s.Platform, "RELIANCE_ROUTE_WRITTEN"); n != 1 {
		t.Errorf("%d route records in the platform's chain for this link", n)
	}

	// The issuer learns nothing: not in its chain, not in its events, not in
	// any row it can read.
	if n := l.audits(t, l.issuer.ID, "RELIANCE_LINK_CREATED"); n != 0 {
		t.Errorf("the issuer's chain holds %d records of the relier's link", n)
	}
	var issuerEvents int
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM domain_events WHERE tenant_id = $1 AND aggregate_type = 'reliance_link'`,
		l.issuer.ID).Scan(&issuerEvents))
	if issuerEvents != 0 {
		t.Errorf("the issuer's tenant holds %d reliance events", issuerEvents)
	}
	var issuerVisible int
	must(t, l.s.Pool.QueryRow(ctx, `SELECT count(*) FROM reliance_links WHERE tenant_id = $1`,
		l.issuer.ID).Scan(&issuerVisible))
	if issuerVisible != 0 {
		t.Errorf("%d links sit in the issuer's tenant", issuerVisible)
	}
}

func (l linked) audits(t *testing.T, tenantID uuid.UUID, auditType string) int {
	t.Helper()
	var n int
	must(t, l.s.Pool.QueryRow(context.Background(), `
		SELECT count(*) FROM audit_records
		 WHERE tenant_id = $1 AND audit_type = $2 AND target_id = $3`,
		tenantID, auditType, l.linkID.String()).Scan(&n))
	return n
}

// §8.5 and §9.4 Q13: a later presentation of the same lineage to the same block
// is the same relationship. It appends a basis and extends the reliance; it does
// not make a second edge, and it does not touch the block.
func TestASecondPresentationExtendsTheLinkRatherThanAddingOne(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)
	// A reliance that already runs further than this credential's own validity —
	// an earlier presentation, or a credential since re-issued with a shorter
	// life. A later presentation must not shorten what the relier was told.
	_, err := l.s.Pool.Exec(ctx, `
		UPDATE reliance_links SET reliance_valid_until = now() + interval '900 days', version = version + 1
		 WHERE link_id = $1`, l.linkID)
	must(t, err)
	var before time.Time
	must(t, l.s.Pool.QueryRow(ctx, `SELECT reliance_valid_until FROM reliance_links WHERE link_id = $1`,
		l.linkID).Scan(&before))

	second := l.again(t)
	l.s.Drive(t, l.relier, second)

	var links, basis, versions int
	var state string
	var after time.Time
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM reliance_links WHERE relier_block_id = $1`, l.block).Scan(&links))
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM reliance_link_basis WHERE link_id = $1`, l.linkID).Scan(&basis))
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT state, reliance_valid_until FROM reliance_links WHERE link_id = $1`, l.linkID).Scan(&state, &after))
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM identity_block_versions WHERE block_id = $1`, l.block).Scan(&versions))
	if links != 1 || basis != 2 {
		t.Fatalf("%d links and %d basis rows", links, basis)
	}
	if state != string(reliance.StateActive) || !after.Equal(before) {
		t.Fatalf("the link is %s until %s, was %s", state, after, before)
	}
	// A link-only presentation delivers no claim, so the block is unchanged: the
	// relier already knew this customer.
	if versions != 1 {
		t.Fatalf("the block has %d versions", versions)
	}
	// And the second session verified on a block it did not provision.
	var sessionState, subtype string
	must(t, l.s.Pool.QueryRow(ctx, `SELECT state, subtype FROM verification_sessions WHERE session_id = $1`,
		second).Scan(&sessionState, &subtype))
	if sessionState != "VERIFIED" || subtype != onboarding.SubtypeLinkOnly {
		t.Fatalf("the %s session is %s", subtype, sessionState)
	}
}

// §7.2 and §30.19: a reuse session holds its person before its decision is
// recorded, exactly as an initial onboarding does. Onboarding the same person by
// reuse a second time would otherwise be decided VERIFIED and then fail to
// activate — a verified decision nothing could apply, and a VERIFIED decision is
// never superseded.
func TestASecondReuseOfTheSamePersonIsNotVerifiedTwice(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)

	// The same credential, presented again with its claims: a second customer
	// record for someone the relier already onboarded by reuse.
	again := l.s.Presented(t, l.issuer, l.relier, l.credentialID, l.transfer.BlockID, l.person)
	l.s.Retrieve(t, l.relier, again.TransferID)
	created, err := l.s.Orchestrator.CreateReuseSession(ctx, onboarding.ReuseRequest{
		TenantID: l.relier.ID, InstitutionID: l.relier.InstitutionID, TransferID: again.TransferID,
		Subtype: onboarding.SubtypeClaims, Principal: "prin_relier", CommandID: uuid.NewString()})
	must(t, err)
	l.s.Drive(t, l.relier, created.SessionID)

	var outcome string
	var reasons []string
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT outcome, reason_codes FROM decisions WHERE session_id = $1 AND state = 'FINAL'`,
		created.SessionID).Scan(&outcome, &reasons))
	if outcome == "VERIFIED" {
		t.Fatalf("a second block for one person was verified (%v)", reasons)
	}
	if !contains(reasons, "DUPLICATE_BLOCK_FOUND") {
		t.Fatalf("the decision does not say why: %v", reasons)
	}
	// And the relier holds one block for them, with one link.
	var blocks, links int
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM identity_blocks WHERE institution_id = $1 AND state = 'ACTIVE'`,
		l.relier.InstitutionID).Scan(&blocks))
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM reliance_links WHERE relier_institution_id = $1`,
		l.relier.InstitutionID).Scan(&links))
	if blocks != 1 || links != 1 {
		t.Fatalf("the relier holds %d active blocks and %d links", blocks, links)
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// §9.3: a relier that already holds this customer links them to the issuer's
// lineage without receiving a claim. The block it already had is untouched — no
// new version, no new claims — and what is new is an EXISTING_CUSTOMER_LINK.
func TestALinkOnlyPresentationConnectsACustomerTheRelierAlreadyHas(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)

	// The relier onboarded this person itself, the ordinary way.
	person := "known-" + uuid.NewString()[:8]
	_, ownBlock := s.Verified(t, relier, person)
	credentialID, issuerBlock := s.IssuedBound(t, issuer, person)

	// And now the holder presents the issuer's credential, link-only.
	presented := s.Presented(t, issuer, relier, credentialID, issuerBlock, person,
		func(in *transfer.RequestInput) {
			in.LinkOnly, in.Claims, in.Purpose = true, nil, "LINK_EXISTING_RELATIONSHIP"
		})
	s.Retrieve(t, relier, presented.TransferID)
	created, err := s.Orchestrator.CreateReuseSession(ctx, onboarding.ReuseRequest{
		TenantID: relier.ID, InstitutionID: relier.InstitutionID, TransferID: presented.TransferID,
		Subtype: onboarding.SubtypeLinkOnly, BlockID: &ownBlock, Principal: "prin_relier",
		CommandID: uuid.NewString()})
	must(t, err)
	s.Drive(t, relier, created.SessionID)

	var linkType, state, purpose string
	must(t, s.Pool.QueryRow(ctx, `
		SELECT link_type, state, purpose_code FROM reliance_links WHERE relier_block_id = $1`,
		ownBlock).Scan(&linkType, &state, &purpose))
	if linkType != reliance.TypeExistingCustomer || state != string(reliance.StateActive) {
		t.Fatalf("a %s %s link", state, linkType)
	}
	if purpose != "LINK_EXISTING_RELATIONSHIP" {
		t.Fatalf("the link is for %s", purpose)
	}
	// The relier's own record of the customer is unchanged: it knew them
	// already, and a link is not a claim.
	var versions int
	must(t, s.Pool.QueryRow(ctx, `SELECT count(*) FROM identity_block_versions WHERE block_id = $1`,
		ownBlock).Scan(&versions))
	if versions != 1 {
		t.Fatalf("the block has %d versions", versions)
	}
	var origin string
	must(t, s.Pool.QueryRow(ctx, `SELECT origin FROM identity_blocks WHERE block_id = $1`, ownBlock).Scan(&origin))
	if origin != identityblock.OriginDirect {
		t.Fatalf("the block's origin became %s", origin)
	}
}

// An expired link is renewed by a new presentation (§30.11): the relationship
// was not wrong, it was out of date.
func TestAnExpiredLinkIsRenewedByANewPresentation(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)
	// As the sweeper will leave it once its validity passes: a reliance that ran
	// from a month ago until yesterday.
	_, err := l.s.Pool.Exec(ctx, `
		UPDATE reliance_links SET state = 'EXPIRED', valid_from = now() - interval '30 days',
			reliance_valid_until = now() - interval '1 day', version = version + 1 WHERE link_id = $1`, l.linkID)
	must(t, err)

	l.s.Drive(t, l.relier, l.again(t))

	var state string
	var until time.Time
	must(t, l.s.Pool.QueryRow(ctx, `SELECT state, reliance_valid_until FROM reliance_links WHERE link_id = $1`,
		l.linkID).Scan(&state, &until))
	if state != string(reliance.StateActive) || !until.After(time.Now()) {
		t.Fatalf("the link is %s until %s", state, until)
	}
	var events int
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM domain_events
		 WHERE tenant_id = $1 AND aggregate_id = $2 AND event_type = 'RelianceLinkRenewed'`,
		l.relier.ID, l.linkID).Scan(&events))
	if events != 1 {
		t.Fatalf("%d renewal events", events)
	}
}

// A link the relier has suspended is not revived by a new presentation: clearing
// it is the relier's decision, not the platform's (§30.11). The session cannot
// verify on it and says so, rather than quietly relying again.
func TestASuspendedLinkStopsTheSessionUntilTheRelierClearsIt(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)
	_, err := l.s.Pool.Exec(ctx, `
		UPDATE reliance_links SET state = 'SUSPENDED', version = version + 1 WHERE link_id = $1`, l.linkID)
	must(t, err)

	second := l.again(t)
	_, err = l.s.DriveErr(t, l.relier, second)
	if reasonOf(err) != reliance.ReasonLinkNotActive {
		t.Fatalf("the session verified on a suspended link: %v", err)
	}
	var state string
	must(t, l.s.Pool.QueryRow(ctx, `SELECT state FROM verification_sessions WHERE session_id = $1`,
		second).Scan(&state))
	if state != "DECISION_MADE" {
		t.Fatalf("the session is %s", state)
	}
	// Its decision stands and can be applied once the link is cleared: nothing
	// was half-written.
	var basis int
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM reliance_link_basis WHERE reuse_session_id = $1`, second).Scan(&basis))
	if basis != 0 {
		t.Fatalf("%d basis rows from a session that could not verify", basis)
	}
	if !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Errorf("the refusal is not a precondition failure: %v", err)
	}
}
