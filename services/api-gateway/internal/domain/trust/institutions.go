package trust

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/institution"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Institution entry bodies. Every institution state change and capability
// grant is a registry entry, so the institutions table is a projection of the
// log (ProjectInstitutions) and nothing about an institution's trust exists
// only in a mutable row.

// InstitutionRegisteredBody records a legal entity and its admin key.
type InstitutionRegisteredBody struct {
	InstitutionID     string `json:"institution_id"`
	LegalEntityRef    string `json:"legal_entity_ref"`
	DisplayName       string `json:"display_name"`
	Environment       string `json:"environment"`
	AdminKeyID        string `json:"admin_key_id"`
	AdminPublicKey    string `json:"admin_public_key"`
	RequestedCanIssue bool   `json:"requested_can_issue"`
	RequestedCanRely  bool   `json:"requested_can_rely"`
	DecidedBy         string `json:"decided_by"`
}

// InstitutionStatusChangedBody records a lifecycle transition.
type InstitutionStatusChangedBody struct {
	InstitutionID string `json:"institution_id"`
	From          string `json:"from"`
	To            string `json:"to"`
	ReasonCode    string `json:"reason_code"`
	DecidedBy     string `json:"decided_by"`
}

// InstitutionCapabilityChangedBody records what governance trusts the
// institution to do.
type InstitutionCapabilityChangedBody struct {
	InstitutionID string `json:"institution_id"`
	CanIssue      bool   `json:"can_issue"`
	CanRely       bool   `json:"can_rely"`
	DecidedBy     string `json:"decided_by"`
}

// Reason codes.
const (
	ReasonPoPInvalid         = "PROOF_OF_POSSESSION_INVALID"
	ReasonNotInRegistry      = "INSTITUTION_NOT_IN_REGISTRY"
	ReasonLegalEntityTaken   = "LEGAL_ENTITY_ALREADY_REGISTERED"
	ReasonAdminKeyProven     = "ADMIN_KEY_PROVEN"
	ReasonApproved           = "DUE_DILIGENCE_COMPLETE"
	ReasonInvalidReasonCode  = "REASON_CODE_INVALID"
	ReasonInvalidEnvironment = "ENVIRONMENT_INVALID"
)

var reasonPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)

// Governance runs the institution lifecycle (§30.1) through the registry.
type Governance struct {
	log *Log
}

// NewGovernance builds the governance service over a registry log.
func NewGovernance(log *Log) (*Governance, error) {
	if log == nil {
		return nil, errors.New("trust: governance needs a registry log")
	}
	return &Governance{log: log}, nil
}

// RegisterRequest is governance recording a new institution.
type RegisterRequest struct {
	LegalEntityRef string
	DisplayName    string
	Environment    string
	AdminKeyID     string
	AdminPublicKey ed25519.PublicKey
	CanIssue       bool
	CanRely        bool
	// Principal is the governance principal's pseudonymous audit id.
	Principal string
	CommandID string
}

// Registration is a registered institution and the nonce its admin key must
// sign. The nonce is returned once; only its hash is kept.
type Registration struct {
	InstitutionID  uuid.UUID
	TenantID       uuid.UUID
	LogSeq         int64
	Nonce          string
	NonceExpiresAt time.Time
	Replayed       bool
}

// registrationSpace namespaces the ids a registration derives from its command.
var registrationSpace = uuid.MustParse("6f1d2a3b-8c4e-5f60-9a7b-1c2d3e4f5a6b")

func governance(principal string) applier.Actor {
	return applier.Actor{Kind: fsm.ActorGovernance, ID: principal}
}

// Register records a legal entity and its institution_admin key: a new tenant,
// an institution in REGISTERED, a single-use nonce for the admin key's proof of
// possession, and the INSTITUTION_REGISTERED entry — one unit.
func (g *Governance) Register(ctx context.Context, req RegisterRequest) (Registration, error) {
	switch {
	case strings.TrimSpace(req.LegalEntityRef) == "" || strings.TrimSpace(req.DisplayName) == "":
		return Registration{}, errors.New("trust: an institution names its legal entity")
	case len(req.AdminPublicKey) != ed25519.PublicKeySize:
		return Registration{}, errors.New("trust: an institution registers with its institution_admin key")
	case !ValidKeyID(req.AdminKeyID):
		return Registration{}, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "admin_key_id is not a path-safe key id")
	case strings.TrimSpace(req.Principal) == "" || req.CommandID == "":
		return Registration{}, errors.New("trust: a registration names its governance principal and command")
	}
	switch req.Environment {
	case "dev", "test", "prod":
	default:
		return Registration{}, fsm.PreconditionFailed(ReasonInvalidEnvironment, "environment is dev, test or prod")
	}
	var taken bool
	if err := g.log.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM institutions WHERE legal_entity_ref = $1)`,
		req.LegalEntityRef).Scan(&taken); err != nil {
		return Registration{}, fmt.Errorf("trust: check legal entity: %w", err)
	}

	// Both ids follow from the command, so a retried registration names the
	// same institution and tenant, and the applier recognises it as a replay.
	out := Registration{
		InstitutionID: uuid.NewSHA1(registrationSpace, []byte("institution:"+g.log.registryID+":"+req.CommandID)),
		TenantID:      uuid.NewSHA1(registrationSpace, []byte("tenant:"+g.log.registryID+":"+req.CommandID)),
	}
	err := g.log.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx); err != nil {
			return err
		}
		res, err := applier.CreateIn(ctx, u, applier.Creation[institution.State]{
			Machine: institution.Machine, Table: "institutions", IDColumn: "institution_id",
			ID: out.InstitutionID, TenantID: out.TenantID, InstitutionID: &out.InstitutionID,
			Command: applier.Command{Trigger: institution.TriggerRegister, Actor: governance(req.Principal), CommandID: req.CommandID},
			Insert: func(ctx context.Context, tx pgx.Tx, state institution.State) error {
				if taken {
					return fsm.Conflict("%s: legal entity %s is already registered", ReasonLegalEntityTaken, req.LegalEntityRef)
				}
				if _, err := tx.Exec(ctx, `INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE',$2)`,
					out.TenantID, req.DisplayName); err != nil {
					return fmt.Errorf("trust: create tenant: %w", err)
				}
				_, err := tx.Exec(ctx, `
					INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment,
						registry_id, admin_key_id, admin_public_key)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
					out.InstitutionID, out.TenantID, req.LegalEntityRef, req.DisplayName, string(state), req.Environment,
					g.log.registryID, req.AdminKeyID, []byte(req.AdminPublicKey))
				if isUniqueViolation(err) {
					return fsm.Conflict("%s: legal entity %s is already registered", ReasonLegalEntityTaken, req.LegalEntityRef)
				}
				return err
			},
		})
		if err != nil {
			return err
		}
		if res.Replayed {
			out.Replayed, out.InstitutionID = true, res.AggregateID
			return nil
		}
		out.Nonce, out.NonceExpiresAt, err = g.log.issueNonceIn(ctx, u, out.InstitutionID, NoncePurposeAdminPoP, req.CommandID+":nonce")
		if err != nil {
			return err
		}
		e, err := g.log.AppendIn(ctx, u, EntryInstitutionRegistered, InstitutionRegisteredBody{
			InstitutionID: out.InstitutionID.String(), LegalEntityRef: req.LegalEntityRef, DisplayName: req.DisplayName,
			Environment: req.Environment, AdminKeyID: req.AdminKeyID, AdminPublicKey: b64(req.AdminPublicKey),
			RequestedCanIssue: req.CanIssue, RequestedCanRely: req.CanRely, DecidedBy: req.Principal,
		})
		if err != nil {
			return err
		}
		out.LogSeq = e.LogSeq
		_, err = u.Tx().Exec(ctx, `UPDATE institutions SET registered_log_seq = $2, last_log_seq = $2 WHERE institution_id = $1`,
			out.InstitutionID, e.LogSeq)
		return err
	})
	if err != nil {
		return Registration{}, err
	}
	if out.Replayed {
		v, err := g.load(ctx, out.InstitutionID)
		if err != nil {
			return Registration{}, err
		}
		out.TenantID, out.LogSeq = v.TenantID, v.RegisteredLogSeq
	}
	return out, nil
}

// AdminProofRequest carries the admin key's signature over its PoP payload.
type AdminProofRequest struct {
	InstitutionID uuid.UUID
	Nonce         string
	Signature     []byte
	Principal     string
	CommandID     string
}

// PoPFor builds the proof-of-possession signing object a key's holder signs:
// its institution's agent signs these exact bytes.
func PoPFor(registryID string, institutionID uuid.UUID, keyID string, purpose signing.Purpose, public ed25519.PublicKey,
	environment, nonce string) ([]byte, error) {
	return signing.Build(signing.CtxKeyRegistrationPoP,
		signing.Header{Typ: signing.HeaderPoP, IssuerInstitutionID: institutionID.String(), KeyID: keyID, Alg: signing.Ed25519},
		signing.PoPPayload{
			RegistryID: registryID, InstitutionID: institutionID.String(), KeyID: keyID, Purpose: string(purpose),
			Alg: string(signing.Ed25519), PublicKey: b64(public), Environment: environment, RegistryNonce: nonce,
		})
}

func verifyPoP(signed, sig []byte, keyID string, public ed25519.PublicKey) error {
	if _, err := signing.Verify(signing.Key{KeyID: keyID, Purpose: signing.PurposeKeyRegistration, Algorithm: signing.Ed25519, Public: public},
		signing.CtxKeyRegistrationPoP, signed, sig); err != nil {
		return fsm.PreconditionFailed(ReasonPoPInvalid, "the proof of possession does not verify: %v", err)
	}
	return nil
}

// SubmitAdminProof verifies the admin key's proof of possession over its
// nonce, redeems the nonce, and moves the institution to PENDING_VERIFICATION.
func (g *Governance) SubmitAdminProof(ctx context.Context, req AdminProofRequest) error {
	v, err := g.load(ctx, req.InstitutionID)
	if err != nil {
		return err
	}
	signed, err := PoPFor(g.log.registryID, v.ID, v.AdminKeyID, signing.PurposeInstitutionAdmin, v.AdminPublicKey, v.Environment, req.Nonce)
	if err != nil {
		return err
	}
	if err := verifyPoP(signed, req.Signature, v.AdminKeyID, v.AdminPublicKey); err != nil {
		return err
	}
	nonceID, err := findNonce(ctx, g.log.db, req.Nonce, v.ID, NoncePurposeAdminPoP)
	if err != nil {
		return err
	}
	return g.transition(ctx, v, institution.TriggerSubmitProof, req.Principal, req.CommandID, ReasonAdminKeyProven, step{
		locks: []applier.LockRef{g.log.nonceLock(nonceID)},
		before: func(ctx context.Context, u *applier.Unit) error {
			return g.log.redeemNonceIn(ctx, u, nonceID, req.CommandID+":redeem")
		},
	})
}

// DecisionRequest is a governance decision on an institution.
type DecisionRequest struct {
	InstitutionID uuid.UUID
	ReasonCode    string
	Principal     string
	CommandID     string
	// CanIssue and CanRely are the capabilities an approval grants.
	CanIssue bool
	CanRely  bool
}

// Approve activates an institution and grants its capabilities: two entries,
// because being active and being trusted to vouch for customers are different
// questions (§5.4).
func (g *Governance) Approve(ctx context.Context, req DecisionRequest) error {
	v, err := g.load(ctx, req.InstitutionID)
	if err != nil {
		return err
	}
	return g.transition(ctx, v, institution.TriggerApprove, req.Principal, req.CommandID, ReasonApproved, step{
		cols: map[string]any{"can_issue": req.CanIssue, "can_rely": req.CanRely, "activated_at": applier.Now},
		extra: []pendingEntry{{t: EntryInstitutionCapabilityChanged, body: InstitutionCapabilityChangedBody{
			InstitutionID: v.ID.String(), CanIssue: req.CanIssue, CanRely: req.CanRely, DecidedBy: req.Principal}}},
	})
}

// Reject refuses a registration.
func (g *Governance) Reject(ctx context.Context, req DecisionRequest) error {
	return g.decide(ctx, req, institution.TriggerReject, step{})
}

// Suspend bars an institution from issuing and relying. Its keys are left as
// they are: a suspension is lifted by reinstatement, and issuance checks the
// institution's state.
func (g *Governance) Suspend(ctx context.Context, req DecisionRequest) error {
	return g.decide(ctx, req, institution.TriggerSuspend, step{cols: map[string]any{"suspended_at": applier.Now}})
}

// Reinstate lifts a suspension.
func (g *Governance) Reinstate(ctx context.Context, req DecisionRequest) error {
	return g.decide(ctx, req, institution.TriggerReinstate, step{cols: map[string]any{"suspended_at": nil}})
}

// Revoke removes an institution from trust permanently, and its keys with it
// in the same unit (§30.1): every key it could still sign with is revoked with
// INSTITUTION_REVOKED, and every key still awaiting approval is rejected.
func (g *Governance) Revoke(ctx context.Context, req DecisionRequest) error {
	if !reasonPattern.MatchString(req.ReasonCode) {
		return fsm.PreconditionFailed(ReasonInvalidReasonCode, "a decision names its reason code")
	}
	v, err := g.load(ctx, req.InstitutionID)
	if err != nil {
		return err
	}
	// The keys are locked with the institution, so they are read first. A key
	// registered in between is caught inside the unit, and the whole revocation
	// runs again with it included.
	for attempt := 1; ; attempt++ {
		open, err := openKeys(ctx, g.log.db, g.log.registryID, v.ID)
		if err != nil {
			return err
		}
		afterKeysRead()
		err = g.transition(ctx, v, institution.TriggerRevoke, req.Principal, req.CommandID, req.ReasonCode, step{
			cols:  map[string]any{"revoked_at": applier.Now, "can_issue": false, "can_rely": false},
			locks: keyLocks(open),
			after: func(ctx context.Context, u *applier.Unit) ([]pendingEntry, error) {
				return g.cascadeKeys(ctx, u, v, open, req.Principal, req.CommandID)
			},
		})
		if errors.Is(err, errKeysChanged) && attempt < 3 {
			continue
		}
		return err
	}
}

// afterKeysRead lets a test register a key between a revocation reading the
// institution's keys and locking them.
var afterKeysRead = func() {}

func (g *Governance) decide(ctx context.Context, req DecisionRequest, t fsm.Trigger, s step) error {
	if !reasonPattern.MatchString(req.ReasonCode) {
		return fsm.PreconditionFailed(ReasonInvalidReasonCode, "a decision names its reason code")
	}
	v, err := g.load(ctx, req.InstitutionID)
	if err != nil {
		return err
	}
	return g.transition(ctx, v, t, req.Principal, req.CommandID, req.ReasonCode, s)
}

// pendingEntry is an entry a unit appends once its rows have moved.
type pendingEntry struct {
	t    EntryType
	body any
	// recorded stores the entry's position on the row it is about.
	recorded func(ctx context.Context, tx pgx.Tx, e Entry) error
}

// appendAll appends entries in order and records each one's position.
func (l *Log) appendAll(ctx context.Context, u *applier.Unit, entries []pendingEntry) ([]Entry, error) {
	out := make([]Entry, 0, len(entries))
	for _, pe := range entries {
		e, err := l.AppendIn(ctx, u, pe.t, pe.body)
		if err != nil {
			return nil, err
		}
		if pe.recorded != nil {
			if err := pe.recorded(ctx, u.Tx(), e); err != nil {
				return nil, err
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// step is what a governance transition does besides moving the institution.
type step struct {
	cols map[string]any
	// locks are rows the unit also moves, taken with the institution's.
	locks []applier.LockRef
	// before runs once the locks are held, before the institution moves.
	before func(context.Context, *applier.Unit) error
	// extra are further entries about the institution, after its status entry.
	extra []pendingEntry
	// after runs once the institution has moved; its entries — about other
	// aggregates — are appended last.
	after func(context.Context, *applier.Unit) ([]pendingEntry, error)
}

// transition applies one institution transition and appends its entries, last,
// in one unit: the rows, then the registry, then the audit chains.
func (g *Governance) transition(ctx context.Context, v InstitutionRow, t fsm.Trigger, principal, commandID, reason string, s step) error {
	if strings.TrimSpace(principal) == "" || commandID == "" {
		return errors.New("trust: a governance decision names its principal and command")
	}
	tr, err := institution.Machine.Find(v.State, t)
	if err != nil {
		return err
	}
	return g.log.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, append([]applier.LockRef{g.institutionLock(v)}, s.locks...)...); err != nil {
			return err
		}
		if s.before != nil {
			if err := s.before(ctx, u); err != nil {
				return err
			}
		}
		res, err := applier.ApplyIn(ctx, u, applier.Change[institution.State]{
			Machine: institution.Machine, Table: "institutions", IDColumn: "institution_id",
			ID: v.ID, TenantID: v.TenantID, InstitutionID: &v.ID, Columns: s.cols,
			Command: applier.Command{Trigger: t, Actor: governance(principal), CommandID: commandID, ReasonCodes: []string{reason}},
		})
		if err != nil || res.Replayed {
			return err
		}
		var consequences []pendingEntry
		if s.after != nil {
			if consequences, err = s.after(ctx, u); err != nil {
				return err
			}
		}
		own, err := g.log.appendAll(ctx, u, append([]pendingEntry{{t: EntryInstitutionStatusChanged, body: InstitutionStatusChangedBody{
			InstitutionID: v.ID.String(), From: string(v.State), To: string(tr.To), ReasonCode: reason, DecidedBy: principal,
		}}}, s.extra...))
		if err != nil {
			return err
		}
		if _, err := u.Tx().Exec(ctx, `UPDATE institutions SET last_log_seq = $2 WHERE institution_id = $1`,
			v.ID, own[len(own)-1].LogSeq); err != nil {
			return err
		}
		_, err = g.log.appendAll(ctx, u, consequences)
		return err
	})
}

func (g *Governance) institutionLock(v InstitutionRow) applier.LockRef {
	return applier.LockRef{
		Ref:   applier.Ref{AggregateType: institution.Machine.Name(), TenantID: v.TenantID, ID: v.ID},
		Table: "institutions", IDColumn: "institution_id",
	}
}

// InstitutionRow is an institution as the registry's projection holds it.
type InstitutionRow struct {
	ID               uuid.UUID
	TenantID         uuid.UUID
	State            institution.State
	Environment      string
	LegalEntityRef   string
	DisplayName      string
	CanIssue         bool
	CanRely          bool
	AdminKeyID       string
	AdminPublicKey   ed25519.PublicKey
	RegisteredLogSeq int64
	LastLogSeq       int64
}

// load reads an institution this registry governs. One registered some other
// way — a Phase 1A fixture, or another registry's — is refused: its history is
// not in this log.
func (g *Governance) load(ctx context.Context, id uuid.UUID) (InstitutionRow, error) {
	v, registry, err := LoadInstitution(ctx, g.log.db, id)
	if err != nil {
		return InstitutionRow{}, err
	}
	if registry != g.log.registryID {
		return InstitutionRow{}, fsm.PreconditionFailed(ReasonNotInRegistry, "institution %s is not in registry %s", id, g.log.registryID)
	}
	return v, nil
}

// LoadInstitution reads an institution and the registry that governs it.
func LoadInstitution(ctx context.Context, db DB, id uuid.UUID) (InstitutionRow, string, error) {
	var (
		v        InstitutionRow
		state    string
		registry *string
		keyID    *string
		pub      []byte
		regSeq   *int64
		lastSeq  *int64
	)
	err := db.QueryRow(ctx, `
		SELECT institution_id, tenant_id, state, environment, legal_entity_ref, display_name, can_issue, can_rely,
		       registry_id, admin_key_id, admin_public_key, registered_log_seq, last_log_seq
		  FROM institutions WHERE institution_id = $1`, id).Scan(
		&v.ID, &v.TenantID, &state, &v.Environment, &v.LegalEntityRef, &v.DisplayName, &v.CanIssue, &v.CanRely,
		&registry, &keyID, &pub, &regSeq, &lastSeq)
	if errors.Is(err, pgx.ErrNoRows) {
		return InstitutionRow{}, "", fsm.NotFound("institution %s does not exist", id)
	}
	if err != nil {
		return InstitutionRow{}, "", fmt.Errorf("trust: read institution: %w", err)
	}
	v.State = institution.State(state)
	if keyID != nil {
		v.AdminKeyID, v.AdminPublicKey = *keyID, pub
	}
	if regSeq != nil {
		v.RegisteredLogSeq = *regSeq
	}
	if lastSeq != nil {
		v.LastLogSeq = *lastSeq
	}
	if registry == nil {
		return v, "", nil
	}
	return v, *registry, nil
}

func strictBody(e Entry, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(e.Body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("entry %d: %s body: %w", e.LogSeq, e.Type, err)
	}
	return nil
}
