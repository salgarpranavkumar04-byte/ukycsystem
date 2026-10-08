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
	"ukyc/services/api-gateway/internal/provision"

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

// InstitutionStatusChangedBody records a lifecycle transition. Governance
// decides every transition but one: an institution may suspend itself, with its
// admin key's co-signature over a SuspensionRecord (§30.1, §21.2).
type InstitutionStatusChangedBody struct {
	InstitutionID string `json:"institution_id"`
	From          string `json:"from"`
	To            string `json:"to"`
	ReasonCode    string `json:"reason_code"`
	DecidedBy     string `json:"decided_by"`
	// Set only when the institution initiated the change.
	InitiatedBy    string `json:"initiated_by,omitempty"`
	AfterLogSeq    int64  `json:"after_log_seq,omitempty"`
	AdminKeyID     string `json:"admin_key_id,omitempty"`
	AdminSignature string `json:"admin_signature,omitempty"`
}

// SuspensionRecord is an institution asking to be suspended, co-signed by its
// admin key. AfterLogSeq is the institution's latest registry position when it
// signed: the request holds only while nothing about the institution has
// changed since, so it cannot be replayed after a reinstatement.
type SuspensionRecord struct {
	RegistryID    string `json:"registry_id"`
	InstitutionID string `json:"institution_id"`
	ReasonCode    string `json:"reason_code"`
	AfterLogSeq   int64  `json:"after_log_seq"`
}

// Cosign is the signing object the institution's admin key signs.
func (r SuspensionRecord) Cosign(adminKeyID string) ([]byte, error) {
	_, digest, err := canonicalBody(r)
	if err != nil {
		return nil, err
	}
	return CosignFor(r.RegistryID, r.InstitutionID, adminKeyID, EntryInstitutionStatusChanged, digest)
}

// ReasonStaleRequest means a co-signed request names a position the
// institution has moved past.
const ReasonStaleRequest = "REQUEST_STALE"

// SelfSuspensionRequest is an institution suspending itself.
type SelfSuspensionRequest struct {
	Record         SuspensionRecord
	AdminSignature []byte
	// InstitutionID is the caller's own institution.
	InstitutionID uuid.UUID
	Principal     string
	CommandID     string
}

// SuspendSelf suspends the caller's own institution on its admin key's
// co-signature: a bank that suspects its keys are misused can stop itself at
// once. Reinstatement stays governance's decision.
func (g *Governance) SuspendSelf(ctx context.Context, req SelfSuspensionRequest) error {
	r := req.Record
	switch {
	case r.RegistryID != g.log.registryID || r.InstitutionID != req.InstitutionID.String():
		return fsm.PreconditionFailed(ReasonKeyRecordInvalid, "the request names another registry or institution")
	case !reasonPattern.MatchString(r.ReasonCode):
		return fsm.PreconditionFailed(ReasonInvalidReasonCode, "a suspension names its reason code")
	}
	v, err := g.load(ctx, req.InstitutionID)
	if err != nil {
		return err
	}
	signed, err := r.Cosign(v.AdminKeyID)
	if err != nil {
		return err
	}
	if err := verifyWith(v.AdminKeyID, signing.PurposeInstitutionAdmin, v.AdminPublicKey, signing.CtxInstitutionCosign,
		signed, req.AdminSignature, ReasonCosignInvalid, "institution_admin co-signature"); err != nil {
		return err
	}
	actor := applier.Actor{Kind: fsm.ActorInstitution, ID: req.Principal}
	return g.transition(ctx, v, institution.TriggerSuspend, req.Principal, req.CommandID, r.ReasonCode, step{
		cols:  map[string]any{"suspended_at": applier.Now},
		actor: &actor,
		before: func(ctx context.Context, u *applier.Unit) error {
			cur, _, err := LoadInstitution(ctx, u.Tx(), v.ID)
			if err != nil {
				return err
			}
			if cur.LastLogSeq != r.AfterLogSeq || cur.AdminKeyID != v.AdminKeyID {
				return fsm.PreconditionFailed(ReasonStaleRequest, "the institution is at registry position %d, not %d; sign again",
					cur.LastLogSeq, r.AfterLogSeq)
			}
			return nil
		},
		annotate: func(b *InstitutionStatusChangedBody) {
			b.InitiatedBy, b.AfterLogSeq, b.AdminKeyID, b.AdminSignature = InitiatedByInstitution, r.AfterLogSeq, v.AdminKeyID, b64(req.AdminSignature)
		},
	})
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
	// ReasonInstitutionRejected is why the keys of a rejected institution are.
	ReasonInstitutionRejected = "INSTITUTION_REJECTED"
)

var reasonPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)

// Governance runs the institution lifecycle (§30.1) through the registry.
type Governance struct {
	log *Log
	// emergencyDelay is how many registry positions a key registered on the
	// emergency path waits before it may be activated (§21.4 step 5).
	emergencyDelay int64
	// nodes: every institution gets its own provisioned node (Phase 2B).
	nodes bool
}

// NewGovernance builds the governance service over a registry log.
func NewGovernance(log *Log) (*Governance, error) {
	if log == nil {
		return nil, errors.New("trust: governance needs a registry log")
	}
	return &Governance{log: log, emergencyDelay: DefaultEmergencyRotationDelay}, nil
}

// WithEmergencyRotationDelay sets how long an emergency replacement waits. A
// delay of zero is accepted and means what it says: Phase 1 ran that way, and a
// deployment that wants it back can ask for it rather than discover it.
func (g *Governance) WithEmergencyRotationDelay(positions int64) *Governance {
	if positions < 0 {
		positions = 0
	}
	g.emergencyDelay = positions
	return g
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
	case signing.CheckPublicKey(req.AdminPublicKey) != nil:
		return Registration{}, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "admin_public_key: %v", signing.CheckPublicKey(req.AdminPublicKey))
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
		// Under the registry head lock, so two registrations cannot both find
		// the same key free.
		if err := g.log.lockHead(ctx, u); err != nil {
			return err
		}
		res, err := applier.CreateIn(ctx, u, applier.Creation[institution.State]{
			Machine: institution.Machine, Table: "institutions", IDColumn: "institution_id",
			ID: out.InstitutionID, TenantID: out.TenantID, InstitutionID: &out.InstitutionID,
			Command: applier.Command{Trigger: institution.TriggerRegister, Actor: governance(req.Principal), CommandID: req.CommandID},
			Insert: func(ctx context.Context, tx pgx.Tx, state institution.State) error {
				if taken {
					return fsm.PreconditionFailed(ReasonLegalEntityTaken, "legal entity %s is already registered", req.LegalEntityRef)
				}
				// Checked only for a new registration: a replayed command finds
				// its own key registered.
				if err := g.keyMaterialFree(ctx, tx, req.AdminKeyID, req.AdminPublicKey); err != nil {
					return err
				}
				afterKeyMaterialChecked()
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
				switch constraint := uniqueViolation(err); {
				case constraint == "":
					return err
				case strings.HasPrefix(constraint, "institutions_admin_"):
					return fsm.PreconditionFailed(ReasonKeyTaken, "key %s, or its public key, is already in the registry", req.AdminKeyID)
				default:
					return fsm.PreconditionFailed(ReasonLegalEntityTaken, "legal entity %s is already registered", req.LegalEntityRef)
				}
			},
		})
		if err != nil {
			return err
		}
		if res.Replayed {
			out.Replayed, out.InstitutionID = true, res.AggregateID
			return nil
		}
		// With institution nodes, the institution's own environment starts
		// provisioning in the same unit that registers it (Phase 2B).
		if g.nodes {
			if err := provision.Register(ctx, u.Tx(), out.InstitutionID, out.TenantID, req.DisplayName); err != nil {
				return fmt.Errorf("trust: start provisioning: %w", err)
			}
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
	s := step{
		cols: map[string]any{"can_issue": req.CanIssue, "can_rely": req.CanRely, "activated_at": applier.Now},
		extra: []pendingEntry{{t: EntryInstitutionCapabilityChanged, body: InstitutionCapabilityChangedBody{
			InstitutionID: v.ID.String(), CanIssue: req.CanIssue, CanRely: req.CanRely, DecidedBy: req.Principal}}},
	}
	// ACTIVE needs governance's approval and a running environment: an
	// institution whose node is not up cannot hold the data it would onboard.
	// The node's runtime moves to ACTIVE in the same unit.
	if g.nodes {
		s.before = func(ctx context.Context, u *applier.Unit) error {
			var state string
			err := u.Tx().QueryRow(ctx, `SELECT state FROM institution_runtimes WHERE institution_id = $1 FOR UPDATE`,
				v.ID).Scan(&state)
			if err != nil || !provision.Ready(state) {
				return fsm.PreconditionFailed(ReasonRuntimeNotReady, "institution %s's node is not SERVICES_READY", v.ID)
			}
			return nil
		}
		s.after = func(ctx context.Context, u *applier.Unit) ([]pendingEntry, error) {
			_, err := u.Tx().Exec(ctx, `UPDATE institution_runtimes SET state = 'ACTIVE' WHERE institution_id = $1`, v.ID)
			return nil, err
		}
	}
	return g.transition(ctx, v, institution.TriggerApprove, req.Principal, req.CommandID, ReasonApproved, s)
}

// ReasonRuntimeNotReady refuses to activate an institution whose node is not
// yet SERVICES_READY.
const ReasonRuntimeNotReady = "INSTITUTION_NODE_NOT_READY"

// WithInstitutionNodes returns governance that provisions each new
// institution's own node and activates none before it is up (Phase 2B).
func (g *Governance) WithInstitutionNodes() *Governance {
	g.nodes = true
	return g
}

// Reject refuses a registration. Keys the institution registered while being
// verified are rejected with it, in the same unit: none can ever be activated.
func (g *Governance) Reject(ctx context.Context, req DecisionRequest) error {
	return g.closeWithKeys(ctx, req, institution.TriggerReject, nil, ReasonInstitutionRejected)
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
	return g.closeWithKeys(ctx, req, institution.TriggerRevoke,
		map[string]any{"revoked_at": applier.Now, "can_issue": false, "can_rely": false}, RevocationInstitutionRevoked)
}

// closeWithKeys moves an institution to a terminal state and every key it
// still has with it: keys awaiting approval are rejected, and keys that could
// sign are revoked, all with keyReason.
func (g *Governance) closeWithKeys(ctx context.Context, req DecisionRequest, t fsm.Trigger, cols map[string]any, keyReason string) error {
	if !reasonPattern.MatchString(req.ReasonCode) {
		return fsm.PreconditionFailed(ReasonInvalidReasonCode, "a decision names its reason code")
	}
	v, err := g.load(ctx, req.InstitutionID)
	if err != nil {
		return err
	}
	// The keys are locked with the institution, so they are read first. A key
	// registered in between is caught inside the unit, and the whole decision
	// runs again with it included.
	for attempt := 1; ; attempt++ {
		open, err := openKeys(ctx, g.log.db, g.log.registryID, v.ID)
		if err != nil {
			return err
		}
		afterKeysRead()
		err = g.transition(ctx, v, t, req.Principal, req.CommandID, req.ReasonCode, step{
			cols:  cols,
			locks: keyLocks(open),
			after: func(ctx context.Context, u *applier.Unit) ([]pendingEntry, error) {
				return g.cascadeKeys(ctx, u, v, open, keyReason, req.Principal, req.CommandID)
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

// afterKeyMaterialChecked lets a test widen the gap between a registration
// finding its key free and inserting it.
var afterKeyMaterialChecked = func() {}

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
	// actor is who moves the institution; governance unless set.
	actor *applier.Actor
	// annotate completes the status entry, for a change the institution made.
	annotate func(*InstitutionStatusChangedBody)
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
		actor := governance(principal)
		if s.actor != nil {
			actor = *s.actor
		}
		res, err := applier.ApplyIn(ctx, u, applier.Change[institution.State]{
			Machine: institution.Machine, Table: "institutions", IDColumn: "institution_id",
			ID: v.ID, TenantID: v.TenantID, InstitutionID: &v.ID, Columns: s.cols,
			Command: applier.Command{Trigger: t, Actor: actor, CommandID: commandID, ReasonCodes: []string{reason}},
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
		status := InstitutionStatusChangedBody{
			InstitutionID: v.ID.String(), From: string(v.State), To: string(tr.To), ReasonCode: reason, DecidedBy: principal,
		}
		if s.annotate != nil {
			s.annotate(&status)
		}
		own, err := g.log.appendAll(ctx, u, append([]pendingEntry{{t: EntryInstitutionStatusChanged, body: status}}, s.extra...))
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
