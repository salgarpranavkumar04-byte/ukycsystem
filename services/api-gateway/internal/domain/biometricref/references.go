package biometricref

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/envelope"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// SourceLiveCapture is the only source a template may come from.
const SourceLiveCapture = "LIVE_CAPTURE"

// Reason codes.
const (
	ReasonNotLiveCapture       = "TEMPLATE_NOT_FROM_LIVE_CAPTURE"
	ReasonQualityBelowMinimum  = "TEMPLATE_QUALITY_BELOW_MINIMUM"
	ReasonNoEnrollmentConsent  = "ENROLLMENT_CONSENT_MISSING"
	ReasonCaptureNotVerified   = "CAPTURE_NOT_LIVE_AND_MATCHED"
	ReasonNotInitialKYC        = "ENROLLMENT_OUTSIDE_INITIAL_KYC"
	ReasonNotYetExpired        = "REFERENCE_NOT_YET_EXPIRED"
	ReasonBlockClosed          = "BLOCK_CLOSED"
	ReasonBlockRevoked         = "BLOCK_REVOKED"
	ReasonConsentRevoked       = "ENROLLMENT_CONSENT_REVOKED"
	ReasonConsentLapsedPending = "ENROLLMENT_CONSENT_LAPSED"
)

// objectType names references in AADs and unwrap authorizations.
const objectType = "holder_biometric_reference"

// DB is what the service reads with outside a unit.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Options are the institution's biometric policy.
type Options struct {
	// MaxAge bounds how long a reference is kept after activation. It never
	// outlives the consent that permits it.
	MaxAge time.Duration
	// MinQualityPPM is the lowest template quality enrolled. Below it there is
	// no reference, and any credential issued later has no holder binding.
	MinQualityPPM int
}

// References enrolls and ends holder biometric references.
type References struct {
	app     *applier.Applier
	db      DB
	keys    keyprovider.KeyProvider
	actorID string
	opts    Options
}

// NewReferences builds the service.
func NewReferences(app *applier.Applier, db DB, keys keyprovider.KeyProvider, actorID string, opts Options) (*References, error) {
	if app == nil || db == nil || keys == nil {
		return nil, errors.New("biometricref: references need an applier, a database and a key provider")
	}
	if strings.TrimSpace(actorID) == "" {
		return nil, errors.New("biometricref: references need a service identity")
	}
	if opts.MaxAge <= 0 || opts.MinQualityPPM <= 0 || opts.MinQualityPPM > 1_000_000 {
		return nil, errors.New("biometricref: a maximum age and a minimum quality in (0, 1000000] are required")
	}
	return &References{app: app, db: db, keys: keys, actorID: actorID, opts: opts}, nil
}

func (r *References) service() applier.Actor {
	return applier.Actor{Kind: fsm.ActorService, ID: r.actorID}
}

// EnrollRequest carries a template extracted from a live capture.
type EnrollRequest struct {
	TenantID           uuid.UUID
	InstitutionID      uuid.UUID
	SessionID          uuid.UUID
	ConsentID          uuid.UUID
	CaptureID          uuid.UUID
	LivenessEvidenceID uuid.UUID
	MatchEvidenceID    uuid.UUID
	Source             string
	// Template is erased by Enroll once sealed, whatever the outcome.
	Template              []byte
	TemplateFormat        string
	QualityPPM            int
	ExtractorModelID      string
	ExtractorModelVersion string
	ProviderClass         verification.ProviderClass
	CommandID             string
}

// Enroll seals a template as the session's reference.
//
// The template comes from the live capture that passed liveness and identity
// match, under consent the holder gave for exactly this. Each of those is
// checked here and again by the database. The template bytes are erased before
// Enroll returns; nothing else keeps them.
func (r *References) Enroll(ctx context.Context, req EnrollRequest) (uuid.UUID, error) {
	defer zero(req.Template)

	switch {
	case req.TenantID == uuid.Nil || req.InstitutionID == uuid.Nil || req.SessionID == uuid.Nil || req.CommandID == "":
		return uuid.Nil, errors.New("biometricref: enrollment needs a tenant, institution, session and command")
	case req.ConsentID == uuid.Nil || req.CaptureID == uuid.Nil || req.LivenessEvidenceID == uuid.Nil || req.MatchEvidenceID == uuid.Nil:
		return uuid.Nil, errors.New("biometricref: enrollment names its consent, capture and evidence")
	case req.Source != SourceLiveCapture:
		return uuid.Nil, fsm.PreconditionFailed(ReasonNotLiveCapture, "a template comes only from a live capture, not %q", req.Source)
	case req.QualityPPM < r.opts.MinQualityPPM || req.QualityPPM > 1_000_000:
		return uuid.Nil, fsm.PreconditionFailed(ReasonQualityBelowMinimum, "template quality %d is below the enrollment minimum", req.QualityPPM)
	case len(req.Template) == 0 || req.TemplateFormat == "" || req.ExtractorModelID == "" || req.ExtractorModelVersion == "":
		return uuid.Nil, errors.New("biometricref: enrollment needs a template, its format and the model that extracted it")
	}

	if existing, err := r.forSession(ctx, req.TenantID, req.SessionID); err != nil || existing != uuid.Nil {
		return existing, err
	}

	id := uuid.Must(uuid.NewV7())
	sealed, wrapped, err := r.seal(ctx, req, id)
	if err != nil {
		return uuid.Nil, err
	}

	var created uuid.UUID
	err = r.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		res, err := applier.CreateIn(ctx, u, applier.Creation[State]{
			Machine: Machine, Table: "holder_biometric_references", IDColumn: "reference_id",
			ID: id, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
			Command: applier.Command{
				Trigger: TriggerEnroll, Actor: r.service(), CommandID: req.CommandID,
				Payload: map[string]any{
					"session_id": req.SessionID.String(), "capture_id": req.CaptureID.String(),
					"consent_id": req.ConsentID.String(), "template_format": req.TemplateFormat,
					"extractor_model_id": req.ExtractorModelID, "extractor_model_version": req.ExtractorModelVersion,
				},
				ModelVersions: []string{req.ExtractorModelID + "@" + req.ExtractorModelVersion},
			},
			Insert: func(ctx context.Context, tx pgx.Tx, state State) error {
				blockID, err := admissible(ctx, tx, req)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `
					INSERT INTO wrapped_deks (dek_id, owner_institution_id, purpose, kek_id, kek_version, wrap_nonce, wrapped_key)
					VALUES ($1,$2,$3,$4,$5,$6,$7)`,
					wrapped.DEKID, req.InstitutionID, string(wrapped.Purpose), wrapped.KEKID, wrapped.KEKVersion,
					wrapped.WrapNonce, wrapped.WrappedKey); err != nil {
					return fmt.Errorf("biometricref: record wrapped key: %w", err)
				}
				_, err = tx.Exec(ctx, `
					INSERT INTO holder_biometric_references (reference_id, tenant_id, institution_id, block_id, session_id,
						consent_id, capture_id, liveness_evidence_id, match_evidence_id, source, template_ct,
						template_dek_id, template_format, template_quality_ppm, extractor_model_id,
						extractor_model_version, provider_class, state)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
					id, req.TenantID, req.InstitutionID, blockID, req.SessionID, req.ConsentID, req.CaptureID,
					req.LivenessEvidenceID, req.MatchEvidenceID, req.Source, sealed, wrapped.DEKID, req.TemplateFormat,
					req.QualityPPM, req.ExtractorModelID, req.ExtractorModelVersion, string(req.ProviderClass), string(state))
				if err != nil {
					return fmt.Errorf("biometricref: insert reference: %w", err)
				}
				return nil
			},
		})
		created = res.AggregateID
		return err
	})
	if err != nil {
		return uuid.Nil, err
	}
	return created, nil
}

// admissible checks the enrollment preconditions inside the transaction and
// returns the session's block. The database trigger checks the same things; this
// is where the caller learns which one failed.
func admissible(ctx context.Context, tx pgx.Tx, req EnrollRequest) (uuid.UUID, error) {
	var (
		subtype    string
		blockID    *uuid.UUID
		blockState *string
	)
	err := tx.QueryRow(ctx, `
		SELECT s.subtype, s.block_id, b.state
		  FROM verification_sessions s LEFT JOIN identity_blocks b ON b.block_id = s.block_id
		 WHERE s.session_id = $1 AND s.tenant_id = $2 AND s.institution_id = $3`,
		req.SessionID, req.TenantID, req.InstitutionID).Scan(&subtype, &blockID, &blockState)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, fsm.NotFound("session %s does not exist for this institution", req.SessionID)
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("biometricref: read session: %w", err)
	}
	if subtype != "INITIAL" || blockID == nil || blockState == nil || *blockState != "PROVISIONAL" {
		return uuid.Nil, fsm.PreconditionFailed(ReasonNotInitialKYC, "a reference is enrolled at initial KYC, while the session's block is provisional")
	}

	var granted bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM consents
		                WHERE consent_id = $1 AND session_id = $2 AND consent_type = $3
		                  AND state = 'GRANTED' AND valid_until > now())`,
		req.ConsentID, req.SessionID, string(consent.TypeBiometricReuseEnrollment)).Scan(&granted); err != nil {
		return uuid.Nil, fmt.Errorf("biometricref: read consent: %w", err)
	}
	if !granted {
		return uuid.Nil, fsm.PreconditionFailed(ReasonNoEnrollmentConsent, "no current BIOMETRIC_REUSE_ENROLLMENT consent for this session")
	}

	var verified int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM evidence
		 WHERE session_id = $1 AND capture_id = $2 AND result = 'PASS' AND state = 'ACTIVE' AND context = 'INITIAL_KYC'
		   AND ((evidence_id = $3 AND evidence_type = 'LIVENESS') OR (evidence_id = $4 AND evidence_type = 'IDENTITY_MATCH'))`,
		req.SessionID, req.CaptureID, req.LivenessEvidenceID, req.MatchEvidenceID).Scan(&verified); err != nil {
		return uuid.Nil, fmt.Errorf("biometricref: read evidence: %w", err)
	}
	if verified != 2 {
		return uuid.Nil, fsm.PreconditionFailed(ReasonCaptureNotVerified, "liveness and identity match must both PASS on capture %s", req.CaptureID)
	}
	return *blockID, nil
}

func (r *References) seal(ctx context.Context, req EnrollRequest, id uuid.UUID) ([]byte, keyprovider.WrappedDEK, error) {
	dek, err := envelope.NewDEK()
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, err
	}
	defer zero(dek)
	dekID := "dek_" + uuid.NewString()
	sealed, err := envelope.Seal(dek, templateAAD(req.TenantID, req.InstitutionID, id, dekID), req.Template)
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, fmt.Errorf("biometricref: encrypt template: %w", err)
	}
	encoded, err := sealed.Encode()
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, err
	}
	wrapped, err := r.keys.WrapDEK(ctx, req.InstitutionID.String(), keyprovider.PurposeBiometric, dekID, dek)
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, fmt.Errorf("biometricref: wrap template key: %w", err)
	}
	return encoded, wrapped, nil
}

// Expire ends a reference that has reached its maximum age.
func (r *References) Expire(ctx context.Context, tenantID, referenceID uuid.UUID, commandID string) error {
	_, err := applier.Apply(ctx, r.app, applier.Change[State]{
		Machine: Machine, Table: "holder_biometric_references", IDColumn: "reference_id", ID: referenceID, TenantID: tenantID,
		Columns: map[string]any{"suspension_id": nil},
		Guard:   expiredGuard(referenceID),
		Command: applier.Command{Trigger: TriggerExpire, Actor: r.service(), CommandID: commandID},
	})
	return err
}

// Destroy shreds an expired or revoked reference: its key is destroyed and its
// ciphertext erased.
//
// Phase 1B adds the guard that no holder match holds a lease on it; Phase 1A
// has no holder matching to wait for.
func (r *References) Destroy(ctx context.Context, tenantID, referenceID uuid.UUID, commandID string) error {
	_, err := applier.Apply(ctx, r.app, r.destroyChange(tenantID, referenceID, TriggerDestroy, commandID, ""))
	return err
}

func (r *References) destroyChange(tenantID, referenceID uuid.UUID, trigger fsm.Trigger, commandID, reason string) applier.Change[State] {
	var reasons []string
	if reason != "" {
		reasons = []string{reason}
	}
	return applier.Change[State]{
		Machine: Machine, Table: "holder_biometric_references", IDColumn: "reference_id", ID: referenceID, TenantID: tenantID,
		Columns: map[string]any{"destroyed_at": applier.Now, "template_ct": []byte{}, "suspension_id": nil},
		Command: applier.Command{Trigger: trigger, Actor: r.service(), CommandID: commandID, ReasonCodes: reasons},
		Effects: func(ctx context.Context, tx pgx.Tx, _ applier.Applied[State]) error {
			_, err := tx.Exec(ctx, `
				UPDATE wrapped_deks SET destroyed_at = now(), wrapped_key = ''::bytea
				 WHERE destroyed_at IS NULL
				   AND dek_id = (SELECT template_dek_id FROM holder_biometric_references WHERE reference_id = $1)`, referenceID)
			return err
		},
	}
}

func expiredGuard(referenceID uuid.UUID) applier.Guard[State] {
	return func(ctx context.Context, tx pgx.Tx, _ applier.Snapshot[State]) error {
		var due bool
		if err := tx.QueryRow(ctx, `SELECT now() >= expires_at FROM holder_biometric_references WHERE reference_id = $1`, referenceID).Scan(&due); err != nil {
			return fmt.Errorf("biometricref: read expiry: %w", err)
		}
		if !due {
			return fsm.PreconditionFailed(ReasonNotYetExpired, "reference %s has not reached its maximum age", referenceID)
		}
		return nil
	}
}

// reference is one reference row as a cascade sees it.
type reference struct {
	id           uuid.UUID
	state        State
	suspensionID *uuid.UUID
	consentID    uuid.UUID
}

func (r *References) live(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]reference, error) {
	rows, err := tx.Query(ctx, `
		SELECT reference_id, state, suspension_id, consent_id FROM holder_biometric_references
		 WHERE state <> 'DESTROYED' AND `+where+` ORDER BY reference_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("biometricref: list references: %w", err)
	}
	defer rows.Close()
	var out []reference
	for rows.Next() {
		var ref reference
		var state string
		if err := rows.Scan(&ref.id, &state, &ref.suspensionID, &ref.consentID); err != nil {
			return nil, fmt.Errorf("biometricref: scan reference: %w", err)
		}
		ref.state = State(state)
		out = append(out, ref)
	}
	return out, rows.Err()
}

func lockRefs(tenantID uuid.UUID, refs []reference) []applier.LockRef {
	out := make([]applier.LockRef, 0, len(refs))
	for _, ref := range refs {
		out = append(out, LockRef(tenantID, ref.id))
	}
	return out
}

// LockRef is a reference's row lock, for a unit that must see its state hold
// — issuance completing a credential bound to it.
func LockRef(tenantID, referenceID uuid.UUID) applier.LockRef {
	return applier.LockRef{
		Ref:   applier.Ref{TenantID: tenantID, AggregateType: Machine.Name(), ID: referenceID},
		Table: "holder_biometric_references", IDColumn: "reference_id",
	}
}

func (r *References) change(tenantID, referenceID uuid.UUID, trigger fsm.Trigger, commandID string, cols map[string]any, reason string) applier.Change[State] {
	var reasons []string
	if reason != "" {
		reasons = []string{reason}
	}
	return applier.Change[State]{
		Machine: Machine, Table: "holder_biometric_references", IDColumn: "reference_id", ID: referenceID, TenantID: tenantID,
		Columns: cols,
		Command: applier.Command{Trigger: trigger, Actor: r.service(), CommandID: commandID, ReasonCodes: reasons},
	}
}

// ---------------------------------------------------------------- block cascade

// BlockDependent carries identity block transitions to the block's references
// (docs/phase-1/02-identity-blocks-and-reliance-graph.md §7.4).
func (r *References) BlockDependent() identityblock.Dependent { return blockDependent{r} }

type blockDependent struct{ r *References }

func (d blockDependent) Name() string { return "holder biometric references" }

func (d blockDependent) Locks(ctx context.Context, tx pgx.Tx, tenantID, blockID uuid.UUID, _ fsm.Trigger) ([]applier.LockRef, error) {
	refs, err := d.r.live(ctx, tx, `tenant_id = $1 AND block_id = $2`, tenantID, blockID)
	return lockRefs(tenantID, refs), err
}

func (d blockDependent) Apply(ctx context.Context, u *applier.Unit, c identityblock.Cascade) error {
	refs, err := d.r.live(ctx, u.Tx(), `tenant_id = $1 AND block_id = $2`, c.TenantID, c.BlockID)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if err := d.apply(ctx, u, c, ref); err != nil {
			return err
		}
	}
	return nil
}

func (d blockDependent) apply(ctx context.Context, u *applier.Unit, c identityblock.Cascade, ref reference) error {
	r := d.r
	cmd := c.CommandID + ":reference:" + ref.id.String()
	do := func(ch applier.Change[State]) error {
		_, err := applier.ApplyIn(ctx, u, ch)
		return err
	}

	switch c.Trigger {
	case identityblock.TriggerActivate:
		if ref.state != StateEnrolled {
			return nil
		}
		// Activated with its block, unless the consent lapsed while the session
		// ran; then there is no reference rather than one without consent.
		var consented bool
		if err := u.Tx().QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM consents WHERE consent_id = $1 AND state = 'GRANTED' AND valid_until > now())`,
			ref.consentID).Scan(&consented); err != nil {
			return fmt.Errorf("biometricref: read consent: %w", err)
		}
		if !consented {
			return do(r.destroyChange(c.TenantID, ref.id, TriggerDiscard, cmd, ReasonConsentLapsedPending))
		}
		ch := r.change(c.TenantID, ref.id, TriggerActivate, cmd, map[string]any{"activated_at": applier.Now, "expires_at": applier.Now}, "")
		maxAge := r.opts.MaxAge
		ch.Effects = func(ctx context.Context, tx pgx.Tx, _ applier.Applied[State]) error {
			// The reference never outlives the consent that permits it.
			_, err := tx.Exec(ctx, `
				UPDATE holder_biometric_references h
				   SET expires_at = least(now() + make_interval(secs => $1), c.valid_until)
				  FROM consents c
				 WHERE h.reference_id = $2 AND c.consent_id = h.consent_id`, maxAge.Seconds(), ref.id)
			return err
		}
		return do(ch)

	case identityblock.TriggerDiscard:
		if ref.state == StateEnrolled {
			return do(r.destroyChange(c.TenantID, ref.id, TriggerDiscard, cmd, ""))
		}

	case identityblock.TriggerSuspend:
		if ref.state == StateActive && c.SuspensionID != nil {
			return do(r.change(c.TenantID, ref.id, TriggerSuspend, cmd, map[string]any{"suspension_id": *c.SuspensionID}, ""))
		}

	case identityblock.TriggerReinstate:
		// Only what this suspension suspended comes back.
		if ref.state != StateSuspended || ref.suspensionID == nil || c.SuspensionID == nil || *ref.suspensionID != *c.SuspensionID {
			return nil
		}
		var expired bool
		if err := u.Tx().QueryRow(ctx, `SELECT now() >= expires_at FROM holder_biometric_references WHERE reference_id = $1`, ref.id).Scan(&expired); err != nil {
			return fmt.Errorf("biometricref: read expiry: %w", err)
		}
		if expired {
			return do(r.change(c.TenantID, ref.id, TriggerExpire, cmd, map[string]any{"suspension_id": nil}, ""))
		}
		return do(r.change(c.TenantID, ref.id, TriggerReinstate, cmd, map[string]any{"suspension_id": nil}, ""))

	case identityblock.TriggerClose, identityblock.TriggerRevoke, identityblock.TriggerArchive:
		if ref.state != StateActive && ref.state != StateSuspended {
			return nil
		}
		reason := ReasonBlockClosed
		if c.Trigger == identityblock.TriggerRevoke {
			reason = ReasonBlockRevoked
		}
		// A closed relationship's credentials run to their validity (§7.4), and
		// the reference is kept for them until the last ends; the block is
		// archived only then, which ends the reference.
		if c.Trigger == identityblock.TriggerClose {
			var bound bool
			if err := u.Tx().QueryRow(ctx, `
				SELECT EXISTS (SELECT 1 FROM credentials
				                WHERE holder_reference_id = $1 AND state IN ('ACTIVE', 'SUSPENDED') AND valid_until > now())`,
				ref.id).Scan(&bound); err != nil {
				return fmt.Errorf("biometricref: read the reference's credentials: %w", err)
			}
			if bound {
				return nil
			}
		}
		return do(r.change(c.TenantID, ref.id, TriggerRevoke, cmd,
			map[string]any{"suspension_id": nil, "revocation_reason": reason}, reason))

	case identityblock.TriggerPurge:
		if ref.state == StateExpired || ref.state == StateRevoked {
			return do(r.destroyChange(c.TenantID, ref.id, TriggerDestroy, cmd, ""))
		}
	}
	return nil
}

// ---------------------------------------------------------------- consent cascade

// ConsentDependent ends a reference when the consent that permits it ends.
func (r *References) ConsentDependent() consent.Dependent { return consentDependent{r} }

type consentDependent struct{ r *References }

func (d consentDependent) Name() string { return "holder biometric references" }

func (d consentDependent) Locks(ctx context.Context, tx pgx.Tx, tenantID, consentID uuid.UUID) ([]applier.LockRef, error) {
	refs, err := d.r.live(ctx, tx, `tenant_id = $1 AND consent_id = $2`, tenantID, consentID)
	return lockRefs(tenantID, refs), err
}

func (d consentDependent) Apply(ctx context.Context, u *applier.Unit, c consent.Change) error {
	if c.Type != consent.TypeBiometricReuseEnrollment {
		return nil
	}
	refs, err := d.r.live(ctx, u.Tx(), `tenant_id = $1 AND consent_id = $2`, c.TenantID, c.ConsentID)
	if err != nil {
		return err
	}
	r := d.r
	for _, ref := range refs {
		cmd := c.CommandID + ":reference:" + ref.id.String()
		var ch applier.Change[State]
		switch {
		case ref.state == StateEnrolled:
			// Not yet active: nothing to keep, so nothing waits for a sweeper.
			ch = r.destroyChange(c.TenantID, ref.id, TriggerDiscard, cmd, ReasonConsentRevoked)
		case (ref.state == StateActive || ref.state == StateSuspended) && c.Trigger == consent.TriggerRevoke:
			ch = r.change(c.TenantID, ref.id, TriggerRevoke, cmd,
				map[string]any{"suspension_id": nil, "revocation_reason": ReasonConsentRevoked}, ReasonConsentRevoked)
		case (ref.state == StateActive || ref.state == StateSuspended) && c.Trigger == consent.TriggerExpire:
			ch = r.change(c.TenantID, ref.id, TriggerExpire, cmd, map[string]any{"suspension_id": nil}, "")
		default:
			continue
		}
		if _, err := applier.ApplyIn(ctx, u, ch); err != nil {
			return err
		}
	}
	return nil
}

func (r *References) forSession(ctx context.Context, tenantID, sessionID uuid.UUID) (uuid.UUID, error) {
	var id uuid.UUID
	err := r.db.QueryRow(ctx, `SELECT reference_id FROM holder_biometric_references WHERE tenant_id = $1 AND session_id = $2`,
		tenantID, sessionID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("biometricref: look up session reference: %w", err)
	}
	return id, nil
}

func templateAAD(tenantID, institutionID, referenceID uuid.UUID, dekID string) envelope.DataAAD {
	return envelope.DataAAD{
		TenantID: tenantID.String(), InstitutionID: institutionID.String(),
		ObjectType: objectType, ObjectID: referenceID.String(),
		Field: "template", SchemaVersion: 1, DEKID: dekID,
	}
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
