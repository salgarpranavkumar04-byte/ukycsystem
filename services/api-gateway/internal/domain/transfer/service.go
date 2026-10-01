package transfer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/institution"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// DB is what the transfer service reads and counts with.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Purposes are the platform's purpose codes (08 §23.3). A relier chooses one;
// the text shown for it is the platform's, never the relier's.
var Purposes = []string{"ACCOUNT_OPENING", "LOAN_ORIGINATION", "INSURANCE_ONBOARDING", "LINK_EXISTING_RELATIONSHIP"}

// PurposeLinkOnly is the purpose of a link-only transfer (04 §15.11).
const PurposeLinkOnly = "LINK_EXISTING_RELATIONSHIP"

// Claims a relier may ask for: the portable claims (09 §28.3). The stand-in
// fixture's subject_token is one in development only.
var (
	portableClaims = []string{"legal_name", "date_of_birth", "address", "nationality"}
	devClaims      = []string{"subject_token"}
)

// Assurance levels a relier may require.
var assurances = []string{"AL1", "AL2", "AL3"}

// Scope is a holder session's scope (08 §24.6).
type Scope string

// Holder session scopes, in the order they are granted.
const (
	ScopeEngaged        Scope = "ENGAGED"
	ScopeSelected       Scope = "SELECTED"
	ScopeVerifiedHolder Scope = "VERIFIED_HOLDER"
)

// scopeRank is that order, and the only place it is written down.
var scopeRank = map[Scope]int{ScopeEngaged: 1, ScopeSelected: 2, ScopeVerifiedHolder: 3}

// AtLeast reports whether a session has been carried as far as a step needs.
// A step asks for the scope it needs, never for the exact scope: a holder the
// platform has verified has passed everything a chosen credential needed.
func (h Holder) AtLeast(need Scope) bool { return scopeRank[h.Scope] >= scopeRank[need] }

// Reason codes.
const (
	ReasonRelierCannotRely   = "RELIER_CANNOT_RELY"
	ReasonPurposeUnknown     = "PURPOSE_UNKNOWN"
	ReasonClaimsInvalid      = "REQUESTED_CLAIMS_INVALID"
	ReasonAssuranceUnknown   = "MIN_ASSURANCE_UNKNOWN"
	ReasonNonceInvalid       = "RP_NONCE_INVALID"
	ReasonNonceReused        = "RP_NONCE_REUSED"
	ReasonCredentialInactive = "CREDENTIAL_NOT_ACTIVE"
	ReasonNotPresentable     = "CREDENTIAL_NOT_PRESENTABLE"
	ReasonIssuerCannotIssue  = "ISSUER_CANNOT_ISSUE"
	ReasonHolderScope        = "HOLDER_SCOPE"
	ReasonCancelled          = "CANCELLED"
	ReasonExpired            = "TRANSFER_EXPIRED"
)

// ErrCodeNotFound is every way a code fails to redeem — unknown, wrong, used,
// expired, revoked, or its transfer past engaging — as one answer, so a
// failure says nothing about which (§30.21: uniform 404).
var ErrCodeNotFound = fsm.NotFound("no such code")

// ErrNotAuthenticated is a holder token that opens no live session.
var ErrNotAuthenticated = errors.New("transfer: not a live holder session")

// ErrThrottled is a limit reached (§15.8): the caller should wait.
var ErrThrottled = errors.New("transfer: throttled")

// Options tune the service. Zero values take the design's defaults.
type Options struct {
	// Env is the deployment environment; subject_token is requestable in dev.
	Env string
	// TransferTTL bounds a transfer from request to authorization (30 min).
	TransferTTL time.Duration
	// RequestCodeTTL and ShareCodeTTL bound the codes (15 and 10 min).
	RequestCodeTTL time.Duration
	ShareCodeTTL   time.Duration
	// HolderIdle is a holder session's idle expiry (30 min).
	HolderIdle time.Duration
	// CodeAttempts is how many wrong human-form secrets end a code (5).
	CodeAttempts int
	// SharesPerHour bounds share-code redemptions per credential (10).
	SharesPerHour int

	// Presence evaluates transfer-time captures, References opens the issuer's
	// enrolled template for one match, and Evidence records what they found.
	// Without all three a holder cannot be verified, and the holder channel
	// says so rather than pretending: Phase 1 has stand-ins, and the liveness
	// engine's adapter is P1.12.
	Presence   PresentationProvider
	References ReferenceSource
	Evidence   *verification.Checks
	// HolderAttempts is how many captures one transfer may carry (3, §15.8),
	// and LineageFailures how many failed verifications a credential lineage
	// may gather in a day, across every relier, before it is locked (5).
	HolderAttempts  int
	LineageFailures int
	// AuthorizationTTL is how long a relier has to retrieve what it was
	// authorized to (24 h, §24.5).
	AuthorizationTTL time.Duration
	// StandingTTL is how long a holder's standing permission to be updated
	// lasts (18 §G.3: 180 days). It is not the transfer's TTL: a permission
	// that stands needs an end the holder was told, and a short one would make
	// the option pointless.
	StandingTTL time.Duration
	// ChallengeTTL is how long a challenge may be answered (2 min), and the
	// capture bounds are how long a capture may last (§17.1).
	ChallengeTTL time.Duration
	MinCaptureMS int
	MaxCaptureMS int
}

func (o *Options) defaults() {
	if o.TransferTTL == 0 {
		o.TransferTTL = 30 * time.Minute
	}
	if o.RequestCodeTTL == 0 {
		o.RequestCodeTTL = 15 * time.Minute
	}
	if o.ShareCodeTTL == 0 {
		o.ShareCodeTTL = 10 * time.Minute
	}
	if o.HolderIdle == 0 {
		o.HolderIdle = 30 * time.Minute
	}
	if o.CodeAttempts == 0 {
		o.CodeAttempts = 5
	}
	if o.HolderAttempts == 0 {
		o.HolderAttempts = 3
	}
	if o.LineageFailures == 0 {
		o.LineageFailures = 5
	}
	if o.AuthorizationTTL == 0 {
		o.AuthorizationTTL = 24 * time.Hour
	}
	if o.StandingTTL == 0 {
		o.StandingTTL = 180 * 24 * time.Hour
	}
	if o.ChallengeTTL == 0 {
		o.ChallengeTTL = 2 * time.Minute
	}
	if o.MinCaptureMS == 0 {
		o.MinCaptureMS = 3000
	}
	if o.MaxCaptureMS == 0 {
		o.MaxCaptureMS = 15000
	}
	if o.SharesPerHour == 0 {
		o.SharesPerHour = 10
	}
}

// Service runs transfers.
type Service struct {
	app      *applier.Applier
	db       DB
	digests  Digester
	platform uuid.UUID
	actorID  string
	opts     Options
}

// NewService builds the service. platform is the platform tenant, whose chain
// the transfer's own records are audited in.
func NewService(app *applier.Applier, db DB, digests Digester, platform uuid.UUID, actorID string, opts Options) (*Service, error) {
	if app == nil || db == nil || digests == nil || platform == uuid.Nil || strings.TrimSpace(actorID) == "" ||
		strings.TrimSpace(opts.Env) == "" {
		return nil, errors.New("transfer: the service needs an applier, a database, a keyring, the platform tenant, an identity and an environment")
	}
	opts.defaults()
	return &Service{app: app, db: db, digests: digests, platform: platform, actorID: actorID, opts: opts}, nil
}

func (s *Service) service() applier.Actor {
	return applier.Actor{Kind: fsm.ActorService, ID: s.actorID}
}

// Lock is a transfer's row lock.
func Lock(transferID uuid.UUID, platform uuid.UUID) applier.LockRef {
	return applier.LockRef{Ref: applier.Ref{TenantID: platform, AggregateType: Machine.Name(), ID: transferID},
		Table: "credential_transfer_sessions", IDColumn: "transfer_session_id"}
}

func (s *Service) lock(transferID uuid.UUID) applier.LockRef { return Lock(transferID, s.platform) }

func codeLock(m interface{ Name() string }, table string, tenant, id uuid.UUID) applier.LockRef {
	idColumn := "code_id"
	if table == "capture_challenges" {
		idColumn = "challenge_id"
	}
	return applier.LockRef{Ref: applier.Ref{TenantID: tenant, AggregateType: m.Name(), ID: id}, Table: table, IDColumn: idColumn}
}

// ---------------------------------------------------------------- requests (EP1)

// RequestInput is a relier asking for claims. It names no holder: a relier
// never supplies or learns one (principle N5).
type RequestInput struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	Purpose       string
	Claims        []string
	MinAssurance  string
	// RPNonce is 128 bits the relier chose, base64url, used once.
	RPNonce   string
	LinkOnly  bool
	Principal string
	CommandID string
}

// Requested is a new transfer and its request code, shown once.
type Requested struct {
	TransferID  uuid.UUID
	RequestCode Code
	ExpiresAt   time.Time
}

// Request creates a transfer and its request code (§30.14 row 1).
func (s *Service) Request(ctx context.Context, in RequestInput) (Requested, error) {
	if in.TenantID == uuid.Nil || in.InstitutionID == uuid.Nil || strings.TrimSpace(in.Principal) == "" || strings.TrimSpace(in.CommandID) == "" {
		return Requested{}, errors.New("transfer: a request names its tenant, institution, principal and command")
	}
	inst, _, err := trust.LoadInstitution(ctx, s.db, in.InstitutionID)
	if err != nil && !fsm.IsCode(err, fsm.CodeNotFound) {
		return Requested{}, err
	}
	if err != nil || inst.TenantID != in.TenantID || inst.State != institution.StateActive || !inst.CanRely {
		return Requested{}, fsm.PreconditionFailed(ReasonRelierCannotRely, "institution %s may not rely on credentials", in.InstitutionID)
	}
	if err := s.validRequest(in); err != nil {
		return Requested{}, err
	}
	nonce, err := base64.RawURLEncoding.DecodeString(in.RPNonce)
	if err != nil || len(nonce) != 16 {
		return Requested{}, fsm.PreconditionFailed(ReasonNonceInvalid, "rp_nonce is 128 bits, base64url")
	}
	nonceDigest := sha256.Sum256(nonce)
	claims := slices.Clone(in.Claims)
	if claims == nil {
		claims = []string{}
	}

	for attempt := 0; ; attempt++ {
		code, err := newCode(s.digests, kindRequest)
		if err != nil {
			return Requested{}, err
		}
		id, codeID := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
		expires := time.Now().Add(s.opts.TransferTTL).UTC().Truncate(time.Microsecond)
		codeExpires := time.Now().Add(min(s.opts.RequestCodeTTL, s.opts.TransferTTL)).UTC().Truncate(time.Microsecond)
		relier := applier.Actor{Kind: fsm.ActorRelier, ID: in.Principal}
		err = s.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
			_, err := applier.CreateIn(ctx, u, applier.Creation[State]{
				Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id",
				ID: id, TenantID: s.platform, InstitutionID: &in.InstitutionID,
				Command: applier.Command{Trigger: TriggerRequest, Actor: relier, CommandID: in.CommandID,
					Payload: map[string]any{"purpose_code": in.Purpose, "requested_claims": claims, "min_assurance": in.MinAssurance,
						"link_only": in.LinkOnly}},
				Insert: func(ctx context.Context, tx pgx.Tx, state State) error {
					_, err := tx.Exec(ctx, `
						INSERT INTO credential_transfer_sessions (transfer_session_id, tenant_id, relying_institution_id, purpose_code,
							requested_claims, min_assurance, rp_nonce_digest, link_only, state, expires_at, request_code_id)
						VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
						id, s.platform, in.InstitutionID, in.Purpose, claims, in.MinAssurance, nonceDigest[:], in.LinkOnly,
						string(state), expires, codeID)
					return err
				},
			})
			if err != nil {
				return err
			}
			_, err = applier.CreateIn(ctx, u, applier.Creation[TokenState]{
				Machine: RequestCodeMachine, Table: "request_codes", IDColumn: "code_id",
				ID: codeID, TenantID: s.platform, InstitutionID: &in.InstitutionID,
				Command: applier.Command{Trigger: TriggerIssueToken, Actor: relier, CommandID: in.CommandID + ":request-code"},
				Insert: func(ctx context.Context, tx pgx.Tx, state TokenState) error {
					_, err := tx.Exec(ctx, `
						INSERT INTO request_codes (code_id, tenant_id, transfer_session_id, code_hash, locator, human_hash, state, expires_at)
						VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
						codeID, s.platform, id, code.qrHash, code.locator, code.humanHash, string(state), codeExpires)
					return err
				},
			})
			return err
		})
		switch {
		case isUnique(err, "credential_transfer_sessions_nonce_once"):
			return Requested{}, fsm.PreconditionFailed(ReasonNonceReused, "this rp_nonce was already used")
		case isUnique(err, "request_codes_live_locator") && attempt < 3:
			continue // a live code already has this locator; draw another
		case err != nil:
			return Requested{}, err
		}
		return Requested{TransferID: id, RequestCode: code.Code, ExpiresAt: expires}, nil
	}
}

func (s *Service) validRequest(in RequestInput) error {
	if !slices.Contains(Purposes, in.Purpose) {
		return fsm.PreconditionFailed(ReasonPurposeUnknown, "purpose %q is not in the catalogue", in.Purpose)
	}
	if !slices.Contains(assurances, in.MinAssurance) {
		return fsm.PreconditionFailed(ReasonAssuranceUnknown, "min_assurance is AL1, AL2 or AL3")
	}
	linkPurpose := in.Purpose == PurposeLinkOnly
	switch {
	case in.LinkOnly != linkPurpose:
		return fsm.PreconditionFailed(ReasonClaimsInvalid, "a link-only request has purpose %s, and only it does", PurposeLinkOnly)
	case in.LinkOnly && len(in.Claims) > 0:
		return fsm.PreconditionFailed(ReasonClaimsInvalid, "a link-only request asks for no claims")
	case !in.LinkOnly && len(in.Claims) == 0:
		return fsm.PreconditionFailed(ReasonClaimsInvalid, "a request asks for at least one claim")
	}
	allowed := portableClaims
	if s.opts.Env == "dev" {
		allowed = append(slices.Clone(portableClaims), devClaims...)
	}
	seen := map[string]bool{}
	for _, c := range in.Claims {
		if !slices.Contains(allowed, c) || seen[c] {
			return fsm.PreconditionFailed(ReasonClaimsInvalid, "requested claims are distinct portable claim names")
		}
		seen[c] = true
	}
	return nil
}

// ---------------------------------------------------------------- share codes

// ShareCodeInput is an issuer handing its own customer a share code, after
// authenticating them in its own channel.
type ShareCodeInput struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	CredentialID  uuid.UUID
	Principal     string
	CommandID     string
}

// ShareCode is an issued share code, shown once.
type ShareCode struct {
	CodeID    uuid.UUID
	Code      Code
	ExpiresAt time.Time
}

// IssueShareCode issues a share code for one of the issuer's ACTIVE
// credentials (§30.21). The code names the credential and nothing else.
func (s *Service) IssueShareCode(ctx context.Context, in ShareCodeInput) (ShareCode, error) {
	if in.TenantID == uuid.Nil || in.InstitutionID == uuid.Nil || in.CredentialID == uuid.Nil ||
		strings.TrimSpace(in.Principal) == "" || strings.TrimSpace(in.CommandID) == "" {
		return ShareCode{}, errors.New("transfer: a share code names its tenant, institution, credential, principal and command")
	}
	var state string
	err := s.db.QueryRow(ctx, `SELECT state FROM credentials WHERE credential_id = $1 AND tenant_id = $2 AND institution_id = $3`,
		in.CredentialID, in.TenantID, in.InstitutionID).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return ShareCode{}, fsm.NotFound("credential %s does not exist", in.CredentialID)
	}
	if err != nil {
		return ShareCode{}, fmt.Errorf("transfer: read the credential: %w", err)
	}
	if state != "ACTIVE" {
		return ShareCode{}, fsm.PreconditionFailed(ReasonCredentialInactive, "credential %s is %s", in.CredentialID, state)
	}
	for attempt := 0; ; attempt++ {
		code, err := newCode(s.digests, kindShare)
		if err != nil {
			return ShareCode{}, err
		}
		id := uuid.Must(uuid.NewV7())
		expires := time.Now().Add(s.opts.ShareCodeTTL).UTC().Truncate(time.Microsecond)
		err = s.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
			_, err := applier.CreateIn(ctx, u, applier.Creation[TokenState]{
				Machine: ShareCodeMachine, Table: "share_codes", IDColumn: "code_id",
				ID: id, TenantID: in.TenantID, InstitutionID: &in.InstitutionID,
				Command: applier.Command{Trigger: TriggerIssueToken, Actor: applier.Actor{Kind: fsm.ActorIssuer, ID: in.Principal},
					CommandID: in.CommandID, Payload: map[string]any{"credential_id": in.CredentialID.String()}},
				Insert: func(ctx context.Context, tx pgx.Tx, state TokenState) error {
					_, err := tx.Exec(ctx, `
						INSERT INTO share_codes (code_id, tenant_id, institution_id, credential_id, code_hash, locator, human_hash, state, expires_at)
						VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
						id, in.TenantID, in.InstitutionID, in.CredentialID, code.qrHash, code.locator, code.humanHash, string(state), expires)
					return err
				},
			})
			return err
		})
		if isUnique(err, "share_codes_live_locator") && attempt < 3 {
			continue
		}
		if err != nil {
			return ShareCode{}, err
		}
		return ShareCode{CodeID: id, Code: code.Code, ExpiresAt: expires}, nil
	}
}

// ---------------------------------------------------------------- redeeming codes

type codeRow struct {
	id, tenant, owner uuid.UUID // owner: the transfer (request code) or the credential (share code)
	qrHash, humanHash []byte
	state             TokenState
	expired           bool
}

// findCode looks a presented code up. A wrong secret under a real locator is
// counted against that code, and ends it at the limit; every failure is the
// same ErrCodeNotFound.
func (s *Service) findCode(ctx context.Context, kind, table, ownerColumn, value string) (codeRow, error) {
	p, err := parseCode(s.digests, kind, value)
	if errors.Is(err, errMalformedCode) {
		return codeRow{}, ErrCodeNotFound
	}
	if err != nil {
		return codeRow{}, err
	}
	where, arg := `code_hash = $1`, any(p.qrHash)
	if p.qrHash == nil {
		where, arg = `locator = $1 AND state = 'ISSUED'`, any(p.locator)
	}
	var c codeRow
	var state string
	err = s.db.QueryRow(ctx, `SELECT code_id, tenant_id, `+ownerColumn+`, code_hash, human_hash, state, expires_at <= now()
		FROM `+table+` WHERE `+where, arg).Scan(&c.id, &c.tenant, &c.owner, &c.qrHash, &c.humanHash, &state, &c.expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return codeRow{}, ErrCodeNotFound
	}
	if err != nil {
		return codeRow{}, fmt.Errorf("transfer: find a code: %w", err)
	}
	c.state = TokenState(state)
	if !p.matches(c.qrHash, c.humanHash) {
		if p.qrHash == nil {
			if err := s.countMiss(ctx, table, c); err != nil {
				return codeRow{}, err
			}
		}
		return codeRow{}, ErrCodeNotFound
	}
	if c.state != TokenIssued || c.expired {
		return codeRow{}, ErrCodeNotFound
	}
	return c, nil
}

// countMiss records a wrong secret against a code, and revokes the code when
// the attempts are spent.
func (s *Service) countMiss(ctx context.Context, table string, c codeRow) error {
	var attempts int
	if err := s.db.QueryRow(ctx, `UPDATE `+table+` SET attempts = attempts + 1 WHERE code_id = $1 RETURNING attempts`, c.id).
		Scan(&attempts); err != nil {
		return fmt.Errorf("transfer: count a wrong code: %w", err)
	}
	if attempts < s.opts.CodeAttempts || c.state != TokenIssued {
		return nil
	}
	m := RequestCodeMachine
	if table == "share_codes" {
		m = ShareCodeMachine
	}
	_, err := applier.Apply(ctx, s.app, applier.Change[TokenState]{
		Machine: m, Table: table, IDColumn: "code_id", ID: c.id, TenantID: c.tenant,
		Command: applier.Command{Trigger: TriggerRevokeToken, Actor: s.service(), CommandID: "attempts:" + c.id.String(),
			ReasonCodes: []string{"ATTEMPTS_EXHAUSTED"}},
	})
	if fsm.IsCode(err, fsm.CodeIllegalTransition) {
		return nil // already ended
	}
	return err
}

// ---------------------------------------------------------------- holder sessions

// Holder is an authenticated holder session.
type Holder struct {
	SessionID  uuid.UUID
	TransferID uuid.UUID
	Scope      Scope
}

// Session is a new holder session: its token, shown once, for a cookie.
type Session struct {
	Holder
	Token     string
	ExpiresAt time.Time
}

// EngageInput is a holder redeeming a request code.
type EngageInput struct {
	Code      string
	CommandID string
}

// Engage redeems a request code and opens the holder's session with its
// transfer (§30.14 row 2).
func (s *Service) Engage(ctx context.Context, in EngageInput) (Session, error) {
	if strings.TrimSpace(in.CommandID) == "" {
		return Session{}, errors.New("transfer: engaging names its command")
	}
	c, err := s.findCode(ctx, kindRequest, "request_codes", "transfer_session_id", in.Code)
	if err != nil {
		return Session{}, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Session{}, fmt.Errorf("transfer: draw a holder token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	tokenHash := sha256.Sum256([]byte(token))
	sessionID := uuid.Must(uuid.NewV7())
	holder := applier.Actor{Kind: fsm.ActorHolder, ID: "holder:" + sessionID.String()}
	var expires time.Time
	err = s.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, s.lock(c.owner), codeLock(RequestCodeMachine, "request_codes", s.platform, c.id)); err != nil {
			return err
		}
		var (
			state          string
			live, codeLive bool
		)
		if err := u.Tx().QueryRow(ctx, `
			SELECT t.state, t.expires_at > now(), r.state = 'ISSUED' AND r.expires_at > now(), t.expires_at
			  FROM credential_transfer_sessions t JOIN request_codes r ON r.transfer_session_id = t.transfer_session_id
			 WHERE t.transfer_session_id = $1 AND r.code_id = $2`, c.owner, c.id).Scan(&state, &live, &codeLive, &expires); err != nil {
			return fmt.Errorf("transfer: read the transfer: %w", err)
		}
		if State(state) != StateRequested || !live || !codeLive {
			return ErrCodeNotFound
		}
		if _, err := applier.ApplyIn(ctx, u, applier.Change[TokenState]{
			Machine: RequestCodeMachine, Table: "request_codes", IDColumn: "code_id", ID: c.id, TenantID: s.platform,
			Columns: map[string]any{"redeemed_at": applier.Now},
			Command: applier.Command{Trigger: TriggerRedeemToken, Actor: holder, CommandID: in.CommandID + ":code"},
		}); err != nil {
			return err
		}
		if _, err := u.Tx().Exec(ctx, `
			INSERT INTO holder_sessions (holder_session_id, tenant_id, transfer_session_id, token_hash, scope, idle_expires_at, expires_at)
			VALUES ($1, $2, $3, $4, 'ENGAGED', least(now() + make_interval(secs => $5), $6), $6)`,
			sessionID, s.platform, c.owner, tokenHash[:], s.opts.HolderIdle.Seconds(), expires); err != nil {
			return fmt.Errorf("transfer: open the holder session: %w", err)
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: c.owner, TenantID: s.platform,
			Columns: map[string]any{"holder_session_id": sessionID},
			Command: applier.Command{Trigger: TriggerEngage, Actor: holder, CommandID: in.CommandID},
		})
		return err
	})
	if err != nil {
		return Session{}, err
	}
	return Session{Holder: Holder{SessionID: sessionID, TransferID: c.owner, Scope: ScopeEngaged}, Token: token, ExpiresAt: expires}, nil
}

// Authenticate opens a holder's session from its token, and slides its idle
// expiry. A token that opens nothing live is ErrNotAuthenticated, whatever the
// reason.
func (s *Service) Authenticate(ctx context.Context, token string) (Holder, error) {
	if token == "" {
		return Holder{}, ErrNotAuthenticated
	}
	sum := sha256.Sum256([]byte(token))
	var (
		h     Holder
		scope string
	)
	err := s.db.QueryRow(ctx, `
		UPDATE holder_sessions SET last_seen_at = now(), idle_expires_at = least(now() + make_interval(secs => $2), expires_at)
		 WHERE token_hash = $1 AND ended_at IS NULL AND idle_expires_at > now() AND expires_at > now()
		RETURNING holder_session_id, transfer_session_id, scope`, sum[:], s.opts.HolderIdle.Seconds()).Scan(&h.SessionID, &h.TransferID, &scope)
	if errors.Is(err, pgx.ErrNoRows) {
		return Holder{}, ErrNotAuthenticated
	}
	if err != nil {
		return Holder{}, fmt.Errorf("transfer: open a holder session: %w", err)
	}
	h.Scope = Scope(scope)
	return h, nil
}

func scopeError(need Scope, h Holder) error {
	return &fsm.Error{Code: fsm.CodeForbidden, Reason: ReasonHolderScope,
		Message: fmt.Sprintf("this step needs a holder session at %s; this one is %s", need, h.Scope)}
}

// ---------------------------------------------------------------- selection (EP2)

// SelectInput is a holder redeeming an issuer's share code.
type SelectInput struct {
	Holder    Holder
	Code      string
	CommandID string
}

// Select redeems a share code and selects its credential for the transfer
// (§30.14 row 3). The share code is the issuer's: its redemption is audited in
// the issuer's chain, naming neither the transfer nor the relier.
func (s *Service) Select(ctx context.Context, in SelectInput) error {
	if strings.TrimSpace(in.CommandID) == "" {
		return errors.New("transfer: selecting names its command")
	}
	if !in.Holder.AtLeast(ScopeEngaged) {
		return scopeError(ScopeEngaged, in.Holder)
	}
	// A holder's retry is the same selection, not a second one. The code it
	// carries is spent by now, so the replay is recognised before it is looked
	// for.
	if done, err := s.replayed(ctx, s.db, in.Holder.TransferID, in.CommandID); err != nil || done {
		return err
	}
	c, err := s.findCode(ctx, kindShare, "share_codes", "credential_id", in.Code)
	if err != nil {
		return err
	}
	var (
		issuer, lineage       uuid.UUID
		bound, issuerCanIssue bool
		issuerState           string
	)
	err = s.db.QueryRow(ctx, `
		SELECT c.institution_id, c.lineage_id, c.holder_reference_id IS NOT NULL, i.state, i.can_issue
		  FROM credentials c JOIN institutions i ON i.institution_id = c.institution_id
		 WHERE c.credential_id = $1`, c.owner).Scan(&issuer, &lineage, &bound, &issuerState, &issuerCanIssue)
	if err != nil {
		return fmt.Errorf("transfer: read the shared credential: %w", err)
	}
	switch {
	case institution.State(issuerState) != institution.StateActive || !issuerCanIssue:
		return fsm.PreconditionFailed(ReasonIssuerCannotIssue, "the credential's issuer may not issue")
	case !bound:
		// No holder reference: no one could be verified as its holder.
		return fsm.PreconditionFailed(ReasonNotPresentable, "the credential is bound to no holder and cannot be presented")
	}
	var recent int
	if err := s.db.QueryRow(ctx, `
		SELECT count(*) FROM share_codes WHERE credential_id = $1 AND state = 'REDEEMED' AND redeemed_at > now() - interval '1 hour'`,
		c.owner).Scan(&recent); err != nil {
		return fmt.Errorf("transfer: count share-code redemptions: %w", err)
	}
	if recent >= s.opts.SharesPerHour {
		return ErrThrottled
	}

	holder := applier.Actor{Kind: fsm.ActorHolder, ID: "holder:" + in.Holder.SessionID.String()}
	return s.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, s.lock(in.Holder.TransferID), codeLock(ShareCodeMachine, "share_codes", c.tenant, c.id)); err != nil {
			return err
		}
		var (
			state          string
			live, codeLive bool
		)
		if err := u.Tx().QueryRow(ctx, `
			SELECT t.state, t.expires_at > now(),
			       (SELECT state = 'ISSUED' AND expires_at > now() FROM share_codes WHERE code_id = $2)
			  FROM credential_transfer_sessions t WHERE t.transfer_session_id = $1`,
			in.Holder.TransferID, c.id).Scan(&state, &live, &codeLive); err != nil {
			return fmt.Errorf("transfer: read the transfer: %w", err)
		}
		if !codeLive {
			return ErrCodeNotFound
		}
		if State(state) != StateHolderEngaged || !live {
			return fsm.PreconditionFailed(ReasonHolderScope, "this transfer is %s, not waiting for a credential", state)
		}
		// In the issuer's chain: a holder redeemed one of its codes. Who asked,
		// and why, is not the issuer's to know.
		if _, err := applier.ApplyIn(ctx, u, applier.Change[TokenState]{
			Machine: ShareCodeMachine, Table: "share_codes", IDColumn: "code_id", ID: c.id, TenantID: c.tenant,
			Columns: map[string]any{"redeemed_at": applier.Now},
			Command: applier.Command{Trigger: TriggerRedeemToken, Actor: applier.Actor{Kind: fsm.ActorHolder, ID: "holder"},
				CommandID: in.CommandID + ":code"},
		}); err != nil {
			return err
		}
		if _, err := u.Tx().Exec(ctx, `UPDATE holder_sessions SET scope = 'SELECTED' WHERE holder_session_id = $1`,
			in.Holder.SessionID); err != nil {
			return fmt.Errorf("transfer: widen the holder session: %w", err)
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: in.Holder.TransferID,
			TenantID: s.platform,
			Columns: map[string]any{"credential_id": c.owner, "issuer_institution_id": issuer, "credential_lineage_id": lineage,
				"share_code_id": c.id, "next_attempt_at": applier.Now, "validation_attempts": 0},
			Command: applier.Command{Trigger: TriggerSelect, Actor: holder, CommandID: in.CommandID},
		})
		return err
	})
}

// consentEnd is what a transfer's end does to its consent (§30.14, §30.15): a
// cancellation revokes one the holder had answered, and expiry expires one
// that was never used. A consent already ended is left alone.
func consentEnd(trigger fsm.Trigger, state consent.State) (applier.Change[consent.State], bool) {
	switch {
	case trigger == TriggerExpire && (state == consent.StateRequested || state == consent.StateCaptured || state == consent.StateGranted):
		return applier.Change[consent.State]{
			Columns: map[string]any{"expired_at": applier.Now},
			Command: applier.Command{Trigger: consent.TriggerExpire},
		}, true
	case trigger == TriggerCancel && (state == consent.StateCaptured || state == consent.StateGranted):
		return applier.Change[consent.State]{
			Columns: map[string]any{"revoked_at": applier.Now, "revocation_reason": consent.ReasonSessionCancelled},
			Command: applier.Command{Trigger: consent.TriggerRevoke, ReasonCodes: []string{consent.ReasonSessionCancelled}},
		}, true
	}
	return applier.Change[consent.State]{}, false
}

// replayed says whether a command has already been applied to a transfer. The
// holder channel stores no idempotency record — a holder is no API principal,
// and the key is not kept — so a retried request is recognised here, before
// preconditions the finished command has already carried the transfer past.
func (s *Service) replayed(ctx context.Context, q Reader, transferID uuid.UUID, commandID string) (bool, error) {
	var found bool
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM domain_events WHERE aggregate_id = $1 AND causation_id = $2)`,
		transferID, commandID).Scan(&found); err != nil {
		return false, fmt.Errorf("transfer: look up a replayed command: %w", err)
	}
	return found, nil
}

// ---------------------------------------------------------------- cancellation and expiry

// CancelInput is a holder or the relier cancelling before authorization.
type CancelInput struct {
	TransferID uuid.UUID
	Actor      applier.Actor
	CommandID  string
}

// Cancel ends an open transfer, revoking its open codes (§30.14).
func (s *Service) Cancel(ctx context.Context, in CancelInput) error {
	return s.end(ctx, in.TransferID, TriggerCancel, in.Actor, ReasonCancelled, in.CommandID, TriggerRevokeToken)
}

// Expire ends an open transfer whose time has run out, expiring its open codes.
func (s *Service) Expire(ctx context.Context, transferID uuid.UUID) error {
	return s.end(ctx, transferID, TriggerExpire, s.service(), ReasonExpired, "expire:"+transferID.String(), TriggerExpireToken)
}

func (s *Service) end(ctx context.Context, transferID uuid.UUID, trigger fsm.Trigger, actor applier.Actor, reason, cmd string,
	tokens fsm.Trigger) error {
	var guard applier.Guard[State]
	if trigger == TriggerExpire {
		guard = func(ctx context.Context, tx pgx.Tx, _ applier.Snapshot[State]) error {
			var due bool
			if err := tx.QueryRow(ctx, `SELECT expires_at <= now() FROM credential_transfer_sessions WHERE transfer_session_id = $1`,
				transferID).Scan(&due); err != nil {
				return err
			}
			if !due {
				return fsm.PreconditionFailed("TRANSFER_NOT_EXPIRED", "transfer %s has time left", transferID)
			}
			return nil
		}
	}
	return s.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		var codes []uuid.UUID
		rows, err := u.Tx().Query(ctx, `SELECT code_id FROM request_codes WHERE transfer_session_id = $1 AND state = 'ISSUED'`, transferID)
		if err != nil {
			return fmt.Errorf("transfer: find open codes: %w", err)
		}
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			codes = append(codes, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		// A transfer takes its consent with it (§30.14): cancelled, a consent
		// the holder had given is revoked; expired, one not yet used expires.
		var (
			consentID    uuid.UUID
			consentState consent.State
		)
		switch err := u.Tx().QueryRow(ctx, `SELECT consent_id, state FROM consents WHERE transfer_session_id = $1`,
			transferID).Scan(&consentID, &consentState); {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return fmt.Errorf("transfer: read the consent: %w", err)
		}
		refs := []applier.LockRef{s.lock(transferID)}
		if consentID != uuid.Nil {
			refs = append(refs, consent.LockRef(s.platform, consentID))
		}
		for _, id := range codes {
			refs = append(refs, codeLock(RequestCodeMachine, "request_codes", s.platform, id))
		}
		if err := u.Lock(ctx, refs...); err != nil {
			return err
		}
		res, err := applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: transferID,
			TenantID: s.platform, Columns: map[string]any{"terminal_reason_code": reason}, Guard: guard,
			Command: applier.Command{Trigger: trigger, Actor: actor, CommandID: cmd, ReasonCodes: []string{reason}},
		})
		if err != nil || res.Replayed {
			return err
		}
		for _, id := range codes {
			if _, err := applier.ApplyIn(ctx, u, applier.Change[TokenState]{
				Machine: RequestCodeMachine, Table: "request_codes", IDColumn: "code_id", ID: id, TenantID: s.platform,
				Command: applier.Command{Trigger: tokens, Actor: s.service(), CommandID: cmd + ":code:" + id.String()},
			}); err != nil {
				return err
			}
		}
		if change, ok := consentEnd(trigger, consentState); ok {
			change.Table, change.IDColumn, change.ID, change.TenantID = "consents", "consent_id", consentID, s.platform
			change.Machine = consent.Machine
			change.Command.Actor, change.Command.CommandID = actor, cmd+":consent"
			if _, err := applier.ApplyIn(ctx, u, change); err != nil {
				return err
			}
			// Whatever ended the transfer ends the standing permission with
			// it: a permission to be updated on a presentation that never
			// completed would be a permission for nothing.
			reason := consent.ReasonSessionCancelled
			standingTrigger := consent.TriggerRevoke
			if trigger == TriggerExpire {
				reason, standingTrigger = "", consent.TriggerExpire
			}
			if err := s.endStanding(ctx, u, transferID, standingTrigger, reason, cmd, actor); err != nil {
				return err
			}
		}
		_, err = u.Tx().Exec(ctx, `UPDATE holder_sessions SET ended_at = now() WHERE transfer_session_id = $1 AND ended_at IS NULL`, transferID)
		return err
	})
}

// ExpireCode ends a code whose time ran out (§30.21), whatever its transfer.
func (s *Service) ExpireCode(ctx context.Context, table string, codeID, tenantID uuid.UUID) error {
	m := RequestCodeMachine
	if table == "share_codes" {
		m = ShareCodeMachine
	}
	_, err := applier.Apply(ctx, s.app, applier.Change[TokenState]{
		Machine: m, Table: table, IDColumn: "code_id", ID: codeID, TenantID: tenantID,
		Guard: func(ctx context.Context, tx pgx.Tx, _ applier.Snapshot[TokenState]) error {
			var due bool
			if err := tx.QueryRow(ctx, `SELECT expires_at <= now() FROM `+table+` WHERE code_id = $1`, codeID).Scan(&due); err != nil {
				return err
			}
			if !due {
				return fsm.PreconditionFailed("CODE_NOT_EXPIRED", "code %s has time left", codeID)
			}
			return nil
		},
		Command: applier.Command{Trigger: TriggerExpireToken, Actor: s.service(), CommandID: "expire:" + codeID.String()},
	})
	return err
}

func isUnique(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == constraint
}
