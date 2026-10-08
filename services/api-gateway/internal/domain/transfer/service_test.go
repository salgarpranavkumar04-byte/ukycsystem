package transfer_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/testenv"
)

// world is Bank A, which issues, Bank B, which relies, and the transfer service.
type world struct {
	s      *testenv.Stack
	svc    *transfer.Service
	issuer testenv.IssuingTenant
	relier testenv.Tenant
}

func newWorld(t *testing.T, opts ...func(*transfer.Options)) world {
	t.Helper()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	o := transfer.Options{Env: "dev", Presence: testenv.Presence{}, References: s.References, Evidence: s.Checks}
	for _, fn := range opts {
		fn(&o)
	}
	svc, err := transfer.NewService(s.App, s.Pool, s.Digests, s.Platform, "svc_transfer", o)
	must(t, err)
	return world{s: s, svc: svc, issuer: issuer, relier: s.RelyingTenant(t)}
}

func nonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (w world) ask(in transfer.RequestInput) (transfer.Requested, error) {
	if in.TenantID == uuid.Nil {
		in.TenantID, in.InstitutionID = w.relier.ID, w.relier.InstitutionID
	}
	if in.Purpose == "" {
		in.Purpose = "ACCOUNT_OPENING"
	}
	if in.Claims == nil && !in.LinkOnly {
		// What the stand-in person's block actually holds.
		in.Claims = []string{"subject_token"}
	}
	if in.MinAssurance == "" {
		in.MinAssurance = "AL1"
	}
	if in.RPNonce == "" {
		in.RPNonce = nonce()
	}
	in.Principal, in.CommandID = "prin_relier", uuid.NewString()
	return w.svc.Request(context.Background(), in)
}

func (w world) request(t *testing.T) transfer.Requested {
	t.Helper()
	r, err := w.ask(transfer.RequestInput{})
	must(t, err)
	return r
}

func (w world) share(t *testing.T, credential uuid.UUID) transfer.ShareCode {
	t.Helper()
	c, err := w.svc.IssueShareCode(context.Background(), transfer.ShareCodeInput{TenantID: w.issuer.ID, InstitutionID: w.issuer.InstitutionID,
		CredentialID: credential, Principal: "prin_issuer", CommandID: uuid.NewString()})
	must(t, err)
	return c
}

func (w world) engage(t *testing.T, code string) transfer.Session {
	t.Helper()
	sess, err := w.svc.Engage(context.Background(), transfer.EngageInput{Code: code, CommandID: uuid.NewString()})
	must(t, err)
	return sess
}

func (w world) state(t *testing.T, id uuid.UUID) string {
	t.Helper()
	var s string
	must(t, w.s.Pool.QueryRow(context.Background(), `SELECT state FROM credential_transfer_sessions WHERE transfer_session_id = $1`, id).Scan(&s))
	return s
}

func reasonOf(err error) string {
	var fe *fsm.Error
	if errors.As(err, &fe) {
		return fe.Reason
	}
	return ""
}

// §30.14 row 1 and EP1: a relier asks for claims with a purpose and a nonce,
// and names no holder. What it may ask is the catalogue's; a nonce is used
// once; an institution that may not rely cannot ask. The request code is shown
// once and kept only as digests.
func TestARelierAsksForClaimsAndNamesNoHolder(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	r := w.request(t)
	if w.state(t, r.TransferID) != "REQUESTED" || !r.ExpiresAt.After(time.Now().Add(29*time.Minute)) {
		t.Fatalf("transfer %s, expiring %s", w.state(t, r.TransferID), r.ExpiresAt)
	}
	if raw, err := base64.RawURLEncoding.DecodeString(r.RequestCode.QR); err != nil || len(raw) != 16 {
		t.Fatalf("QR form %q", r.RequestCode.QR)
	}
	if len(r.RequestCode.Human) != 11 || r.RequestCode.Human[4] != '-' {
		t.Fatalf("human form %q", r.RequestCode.Human)
	}
	var stored string
	must(t, w.s.Pool.QueryRow(ctx, `SELECT encode(code_hash, 'hex') || encode(human_hash, 'hex') || locator FROM request_codes
		WHERE transfer_session_id = $1`, r.TransferID).Scan(&stored))
	if strings.Contains(stored, r.RequestCode.QR) || strings.Contains(stored, strings.ReplaceAll(r.RequestCode.Human, "-", "")) {
		t.Fatal("a request code is stored in the clear")
	}
	// The transfer's records are the platform's: none in the relier's chain.
	var relierAudit int
	must(t, w.s.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_records WHERE target_id = $1 AND tenant_id <> $2`,
		r.TransferID.String(), w.s.Platform).Scan(&relierAudit))
	if relierAudit != 0 {
		t.Fatal("the transfer is audited outside the platform's chain")
	}

	plain := w.s.Tenant(t) // an institution never approved to rely
	used := nonce()
	_, err := w.ask(transfer.RequestInput{RPNonce: used})
	must(t, err)
	for name, c := range map[string]struct {
		in     transfer.RequestInput
		reason string
	}{
		"a nonce used twice":              {transfer.RequestInput{RPNonce: used}, transfer.ReasonNonceReused},
		"a short nonce":                   {transfer.RequestInput{RPNonce: "c2hvcnQ"}, transfer.ReasonNonceInvalid},
		"an unknown purpose":              {transfer.RequestInput{Purpose: "MARKETING"}, transfer.ReasonPurposeUnknown},
		"an unknown claim":                {transfer.RequestInput{Claims: []string{"legal_name", "income"}}, transfer.ReasonClaimsInvalid},
		"a claim twice":                   {transfer.RequestInput{Claims: []string{"legal_name", "legal_name"}}, transfer.ReasonClaimsInvalid},
		"no claims":                       {transfer.RequestInput{Claims: []string{}}, transfer.ReasonClaimsInvalid},
		"link-only with claims":           {transfer.RequestInput{LinkOnly: true, Purpose: transfer.PurposeLinkOnly, Claims: []string{"legal_name"}}, transfer.ReasonClaimsInvalid},
		"link purpose, not link-only":     {transfer.RequestInput{Purpose: transfer.PurposeLinkOnly}, transfer.ReasonClaimsInvalid},
		"an unknown assurance":            {transfer.RequestInput{MinAssurance: "AL9"}, transfer.ReasonAssuranceUnknown},
		"an institution that cannot rely": {transfer.RequestInput{TenantID: plain.ID, InstitutionID: plain.InstitutionID}, transfer.ReasonRelierCannotRely},
	} {
		if _, err := w.ask(c.in); reasonOf(err) != c.reason {
			t.Errorf("%s: %v, want %s", name, err, c.reason)
		}
	}
	link, err := w.ask(transfer.RequestInput{LinkOnly: true, Purpose: transfer.PurposeLinkOnly})
	must(t, err)
	if w.state(t, link.TransferID) != "REQUESTED" {
		t.Fatal("a link-only request was not made")
	}
}

// §30.14 row 2: a holder engages by redeeming the request code, in either form,
// once. A holder session opens, bound to the transfer.
func TestAHolderEngagesOnceWithEitherForm(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	first := w.request(t)
	sess := w.engage(t, first.RequestCode.QR)
	if sess.TransferID != first.TransferID || sess.Scope != transfer.ScopeEngaged || w.state(t, first.TransferID) != "HOLDER_ENGAGED" {
		t.Fatalf("session %+v, transfer %s", sess.Holder, w.state(t, first.TransferID))
	}
	if h, err := w.svc.Authenticate(ctx, sess.Token); err != nil || h.SessionID != sess.SessionID {
		t.Fatalf("the session's token: %+v, %v", h, err)
	}
	if _, err := w.svc.Engage(ctx, transfer.EngageInput{Code: first.RequestCode.QR, CommandID: uuid.NewString()}); !errors.Is(err, transfer.ErrCodeNotFound) {
		t.Fatalf("a request code redeemed twice: %v", err)
	}
	if _, err := w.svc.Engage(ctx, transfer.EngageInput{Code: first.RequestCode.Human, CommandID: uuid.NewString()}); !errors.Is(err, transfer.ErrCodeNotFound) {
		t.Fatalf("the used code's other form: %v", err)
	}

	// Typed, as a person would: lower case, no hyphen, and a letter O for a zero.
	second := w.request(t)
	typed := strings.ToLower(strings.ReplaceAll(second.RequestCode.Human, "-", ""))
	typed = strings.ReplaceAll(typed, "0", "o")
	if s := w.engage(t, typed); s.TransferID != second.TransferID {
		t.Fatalf("the human form engaged transfer %s", s.TransferID)
	}
	if _, err := w.svc.Authenticate(ctx, "not-a-token"); !errors.Is(err, transfer.ErrNotAuthenticated) {
		t.Fatalf("a made-up token: %v", err)
	}
}

// §30.21: every failure to redeem is the same answer. Wrong secrets under a
// real locator are counted, and the code ends at the limit, after which even
// the right code fails.
func TestWrongCodesAreOneAnswerAndCounted(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	r := w.request(t)
	locator := r.RequestCode.Human[:4]
	for i := range 5 {
		if _, err := w.svc.Engage(ctx, transfer.EngageInput{Code: locator + "-000000", CommandID: uuid.NewString()}); !errors.Is(err, transfer.ErrCodeNotFound) {
			t.Fatalf("wrong secret %d: %v", i, err)
		}
	}
	var state string
	var attempts int
	must(t, w.s.Pool.QueryRow(ctx, `SELECT state, attempts FROM request_codes WHERE transfer_session_id = $1`, r.TransferID).Scan(&state, &attempts))
	if state != "REVOKED" || attempts != 5 {
		t.Fatalf("after five wrong secrets: %s, %d attempts", state, attempts)
	}
	for name, code := range map[string]string{
		"the right code, now revoked": r.RequestCode.QR,
		"an unknown code":             nonce(),
		"garbage":                     "hello world",
		"empty":                       "",
	} {
		if _, err := w.svc.Engage(ctx, transfer.EngageInput{Code: code, CommandID: uuid.NewString()}); err != transfer.ErrCodeNotFound {
			t.Errorf("%s: %v, want the one not-found answer", name, err)
		}
	}
}

// §30.14 row 3 and EP2: the holder redeems the issuer's share code, which
// selects its credential for the transfer. The issuer's chain records that a
// holder redeemed one of its codes, and nothing of the transfer or the relier.
func TestSelectionTellsTheIssuerNothing(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	cred, _ := w.s.IssuedBound(t, w.issuer, "presenter-"+uuid.NewString()[:8])
	code := w.share(t, cred)
	r := w.request(t)
	sess := w.engage(t, r.RequestCode.QR)
	must(t, w.svc.Select(ctx, transfer.SelectInput{Holder: sess.Holder, Code: code.Code.Human, CommandID: uuid.NewString()}))

	var (
		state            string
		selected, issuer uuid.UUID
		scope            string
	)
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT t.state, t.credential_id, t.issuer_institution_id, h.scope FROM credential_transfer_sessions t
		  JOIN holder_sessions h ON h.holder_session_id = t.holder_session_id WHERE t.transfer_session_id = $1`,
		r.TransferID).Scan(&state, &selected, &issuer, &scope))
	if state != "CREDENTIAL_SELECTED" || selected != cred || issuer != w.issuer.InstitutionID || scope != "SELECTED" {
		t.Fatalf("after selection: %s, %s, %s, %s", state, selected, issuer, scope)
	}
	// The relier still sees only that the transfer is in progress.
	view, err := transfer.RelierProjection(ctx, w.s.Pool, w.relier.InstitutionID, r.TransferID)
	must(t, err)
	if view.Status != transfer.RelierInProgress || view.IssuerInstitutionID != nil {
		t.Fatalf("the relier's view after selection: %+v", view)
	}
	if _, err := transfer.RelierProjection(ctx, w.s.Pool, w.issuer.InstitutionID, r.TransferID); !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("another institution read the relier's transfer: %v", err)
	}

	// Everything the issuer's tenant holds about the redemption.
	rows, err := w.s.Pool.Query(ctx, `
		SELECT coalesce(payload::text, '') || actor_id FROM domain_events WHERE tenant_id = $1 AND aggregate_id = $2
		UNION ALL
		SELECT actor_id || coalesce(correlation_id::text, '') FROM audit_records WHERE tenant_id = $1 AND target_id = $3`,
		w.issuer.ID, code.CodeID, code.CodeID.String())
	must(t, err)
	defer rows.Close()
	var seen int
	for rows.Next() {
		var text string
		must(t, rows.Scan(&text))
		seen++
		for _, leak := range []string{r.TransferID.String(), w.relier.InstitutionID.String(), w.relier.ID.String(), sess.SessionID.String()} {
			if strings.Contains(text, leak) {
				t.Errorf("the issuer's records of its share code name %s", leak)
			}
		}
	}
	must(t, rows.Err())
	if seen < 4 {
		t.Fatalf("the issuer's chain holds %d records of its code's issue and redemption", seen)
	}
}

// A credential bound to no holder cannot be presented; its code stays unused.
// Share codes are for ACTIVE credentials, and a holder must be engaged, not
// further, to select.
func TestOnlyABoundActiveCredentialIsSelected(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	unbound, _ := w.s.Issued(t, w.issuer, "unbound-"+uuid.NewString()[:8])
	code := w.share(t, unbound)
	sess := w.engage(t, w.request(t).RequestCode.QR)
	err := w.svc.Select(ctx, transfer.SelectInput{Holder: sess.Holder, Code: code.Code.QR, CommandID: uuid.NewString()})
	if reasonOf(err) != transfer.ReasonNotPresentable {
		t.Fatalf("an unbound credential: %v", err)
	}
	var state string
	must(t, w.s.Pool.QueryRow(ctx, `SELECT state FROM share_codes WHERE code_id = $1`, code.CodeID).Scan(&state))
	if state != "ISSUED" {
		t.Fatalf("a refused selection used the code: %s", state)
	}

	bound, _ := w.s.IssuedBound(t, w.issuer, "bound-"+uuid.NewString()[:8])
	must(t, w.s.Statuses.Revoke(ctx, credentialRequest(w, bound)))
	if _, err := w.svc.IssueShareCode(ctx, transfer.ShareCodeInput{TenantID: w.issuer.ID, InstitutionID: w.issuer.InstitutionID,
		CredentialID: bound, Principal: "prin_issuer", CommandID: uuid.NewString()}); reasonOf(err) != transfer.ReasonCredentialInactive {
		t.Fatalf("a share code for a revoked credential: %v", err)
	}
	if _, err := w.svc.IssueShareCode(ctx, transfer.ShareCodeInput{TenantID: w.relier.ID, InstitutionID: w.relier.InstitutionID,
		CredentialID: unbound, Principal: "prin_relier", CommandID: uuid.NewString()}); !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("a share code for another bank's credential: %v", err)
	}

	// An issuer that may no longer issue: its credentials are not selected.
	held, _ := w.s.IssuedBound(t, w.issuer, "held-"+uuid.NewString()[:8])
	heldCode := w.share(t, held)
	must(t, w.s.Governance.Suspend(ctx, trust.DecisionRequest{InstitutionID: w.issuer.InstitutionID, ReasonCode: "SUPERVISORY_HOLD",
		Principal: "prin_gov", CommandID: uuid.NewString()}))
	sess3 := w.engage(t, w.request(t).RequestCode.QR)
	if err := w.svc.Select(ctx, transfer.SelectInput{Holder: sess3.Holder, Code: heldCode.Code.QR, CommandID: uuid.NewString()}); reasonOf(err) != transfer.ReasonIssuerCannotIssue {
		t.Fatalf("a suspended issuer's credential: %v", err)
	}
	must(t, w.s.Governance.Reinstate(ctx, trust.DecisionRequest{InstitutionID: w.issuer.InstitutionID, ReasonCode: "HOLD_LIFTED",
		Principal: "prin_gov", CommandID: uuid.NewString()}))

	selectedBound, _ := w.s.IssuedBound(t, w.issuer, "twice-"+uuid.NewString()[:8])
	sess2 := w.engage(t, w.request(t).RequestCode.QR)
	must(t, w.svc.Select(ctx, transfer.SelectInput{Holder: sess2.Holder, Code: w.share(t, selectedBound).Code.QR, CommandID: uuid.NewString()}))
	h, err := w.svc.Authenticate(ctx, sess2.Token)
	must(t, err)
	// A second selection is refused by where the transfer is, not by what the
	// session may do: a holder carried further has not lost the right to the
	// steps before, those steps are simply over.
	err = w.svc.Select(ctx, transfer.SelectInput{Holder: h, Code: w.share(t, selectedBound).Code.QR, CommandID: uuid.NewString()})
	if reasonOf(err) != transfer.ReasonHolderScope || fsm.IsCode(err, fsm.CodeForbidden) {
		t.Fatalf("selecting again from a SELECTED session: %v", err)
	}
}

// §15.8: share-code redemptions per credential per hour are bounded.
func TestShareCodeRedemptionsAreThrottled(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, func(o *transfer.Options) { o.SharesPerHour = 1 })
	cred, _ := w.s.IssuedBound(t, w.issuer, "busy-"+uuid.NewString()[:8])
	first := w.engage(t, w.request(t).RequestCode.QR)
	must(t, w.svc.Select(ctx, transfer.SelectInput{Holder: first.Holder, Code: w.share(t, cred).Code.QR, CommandID: uuid.NewString()}))
	second := w.engage(t, w.request(t).RequestCode.QR)
	err := w.svc.Select(ctx, transfer.SelectInput{Holder: second.Holder, Code: w.share(t, cred).Code.QR, CommandID: uuid.NewString()})
	if !errors.Is(err, transfer.ErrThrottled) {
		t.Fatalf("a second redemption within the hour: %v", err)
	}
}

// A transfer ends by cancellation or by its time running out. Its open codes
// end with it, and its holder session closes.
func TestATransferEndsByCancellationOrExpiry(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, func(o *transfer.Options) { o.TransferTTL = time.Second })
	cancelled := w.request(t)
	must(t, w.svc.Cancel(ctx, transfer.CancelInput{TransferID: cancelled.TransferID,
		Actor: applier.Actor{Kind: fsm.ActorRelier, ID: "prin_relier"}, CommandID: uuid.NewString()}))
	var codeState string
	must(t, w.s.Pool.QueryRow(ctx, `SELECT state FROM request_codes WHERE transfer_session_id = $1`, cancelled.TransferID).Scan(&codeState))
	if w.state(t, cancelled.TransferID) != "CANCELLED" || codeState != "REVOKED" {
		t.Fatalf("cancelled: transfer %s, code %s", w.state(t, cancelled.TransferID), codeState)
	}

	gone := w.engage(t, w.request(t).RequestCode.QR)
	must(t, w.svc.Cancel(ctx, transfer.CancelInput{TransferID: gone.TransferID,
		Actor: applier.Actor{Kind: fsm.ActorHolder, ID: "holder:" + gone.SessionID.String()}, CommandID: uuid.NewString()}))
	if _, err := w.svc.Authenticate(ctx, gone.Token); !errors.Is(err, transfer.ErrNotAuthenticated) {
		t.Fatalf("a cancelled transfer's holder session still opens: %v", err)
	}

	engaged := w.request(t)
	sess := w.engage(t, engaged.RequestCode.QR)
	if err := w.svc.Expire(ctx, engaged.TransferID); reasonOf(err) != "TRANSFER_NOT_EXPIRED" {
		t.Fatalf("expired early: %v", err)
	}
	time.Sleep(1100 * time.Millisecond)
	must(t, w.svc.Expire(ctx, engaged.TransferID))
	if w.state(t, engaged.TransferID) != "EXPIRED" {
		t.Fatalf("after its time: %s", w.state(t, engaged.TransferID))
	}
	if _, err := w.svc.Authenticate(ctx, sess.Token); !errors.Is(err, transfer.ErrNotAuthenticated) {
		t.Fatalf("an expired transfer's holder session still opens: %v", err)
	}
}

func credentialRequest(w world, id uuid.UUID, reason ...string) credential.StatusRequest {
	code := credential.ReasonIssuerRevoked
	if len(reason) > 0 {
		code = reason[0]
	}
	return credential.StatusRequest{TenantID: w.issuer.ID, CredentialID: id, ReasonCode: code,
		Actor: applier.Actor{Kind: fsm.ActorIssuer, ID: "prin_issuer"}, CommandID: uuid.NewString()}
}
