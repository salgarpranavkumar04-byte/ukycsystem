package reuse

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// What a verified reuse session leaves behind (§8.5, 03 §11.5).
//
// Bank B's block holds the claims the holder disclosed to it, and Bank B's
// graph holds one link: this block relies on that credential lineage, for this
// purpose, until the credential's own validity runs out. The link is written in
// the same transaction as the session's move to VERIFIED — the database refuses
// a basis whose reuse session has not verified — so a link never exists without
// the decision that justified it, and a decision never stands without its link.

// Onboarding applies a verified reuse session's effects.
type Onboarding struct {
	db         DB
	deliveries Deliveries
	blocks     *identityblock.Blocks
	links      *reliance.Links
}

// NewOnboarding builds the service.
func NewOnboarding(db DB, deliveries Deliveries, blocks *identityblock.Blocks, links *reliance.Links) (*Onboarding, error) {
	if db == nil || deliveries == nil || blocks == nil || links == nil {
		return nil, errors.New("reuse: onboarding needs a database, deliveries, blocks and links")
	}
	return &Onboarding{db: db, deliveries: deliveries, blocks: blocks, links: links}, nil
}

// Request is the session whose decision is being applied.
type Request struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	SessionID     uuid.UUID
	BlockID       uuid.UUID
	// DecisionID is the relier's own standing VERIFIED decision.
	DecisionID    uuid.UUID
	PolicyVersion string
	CommandID     string
}

// Prepared is everything the effects need, read and decrypted outside any
// transaction: the claims the block will hold, and the link the graph will.
type Prepared struct {
	// Claims and Lookup are what the relier's block records about the person.
	Claims identityblock.Claims
	Lookup identityblock.LookupSubject
	// Version is the block version to write. A LINK_ONLY session writes none.
	Version *identityblock.VersionRequest
	// Link is the reliance the decision creates or extends.
	Link reliance.CreateRequest
	// ExistingLink is the link this presentation will extend, if there is one:
	// the caller locks it before the unit writes.
	ExistingLink uuid.UUID
	// EvidenceIDs are the session's live records, consumed by the decision.
	EvidenceIDs []uuid.UUID
}

// Prepare reads the session, its delivery and the evidence that justified it.
// It decrypts the delivered claims, so it runs outside any transaction and is
// audited as a relier access like any other read of them.
func (o *Onboarding) Prepare(ctx context.Context, req Request, riskCategory identityblock.RiskCategory) (Prepared, error) {
	var out Prepared
	if req.TenantID == uuid.Nil || req.InstitutionID == uuid.Nil || req.SessionID == uuid.Nil ||
		req.BlockID == uuid.Nil || req.DecisionID == uuid.Nil || req.CommandID == "" {
		return out, errors.New("reuse: applying a decision needs the session, its block, its decision and a command")
	}
	planVersion, transferID, err := sessionOf(ctx, o.db, req.TenantID, req.SessionID)
	if err != nil {
		return out, err
	}
	if req.PolicyVersion == "" {
		req.PolicyVersion = planVersion
	}

	t, err := o.transferRow(ctx, transferID)
	if err != nil {
		return out, err
	}
	evidence, ids, err := o.reuseEvidence(ctx, req.TenantID, req.SessionID)
	if err != nil {
		return out, err
	}
	out.EvidenceIDs = ids

	delivery, err := o.deliveries.Retrieve(ctx, transfer.RetrieveInput{TenantID: req.TenantID,
		InstitutionID: req.InstitutionID, TransferID: transferID, Principal: applierPrincipal,
		CommandID: req.CommandID + ":claims"})
	if err != nil {
		return out, err
	}

	validUntil, err := time.Parse(time.RFC3339, evidence.credentialValidUntil)
	if err != nil {
		return out, fmt.Errorf("reuse: the intake recorded no usable credential validity: %w", err)
	}
	out.Claims, out.Lookup = blockClaims(delivery)
	if !delivery.LinkOnly {
		out.Version = &identityblock.VersionRequest{
			TenantID: req.TenantID, InstitutionID: req.InstitutionID, BlockID: req.BlockID,
			SessionID: req.SessionID, DecisionID: req.DecisionID, Claims: out.Claims, Lookup: out.Lookup,
			Origin: identityblock.OriginReuse, EvidenceIDs: ids, RiskCategory: riskCategory,
			CommandID: req.CommandID + ":block",
		}
	}

	linkType := reliance.TypeCredentialReliance
	if delivery.LinkOnly {
		linkType = reliance.TypeExistingCustomer
	}
	out.Link = reliance.CreateRequest{
		TenantID: req.TenantID, InstitutionID: req.InstitutionID, BlockID: req.BlockID,
		IssuerInstitutionID: t.issuer, LineageID: t.lineage, LinkType: linkType,
		PurposeCode: delivery.PurposeCode, RelianceValidUntil: validUntil,
		UpstreamAssurance: evidence.upstreamAssurance, HolderVerificationAssurance: evidence.holderAssurance,
		CommandID: req.CommandID + ":link",
		Basis: reliance.Basis{
			TransferSessionID: transferID, ReuseSessionID: req.SessionID, DecisionID: req.DecisionID,
			ConsentID: t.consent, AuthorizationID: t.authorization,
			AuthenticityEvidenceID: t.authenticity, ValidityEvidenceID: t.validity,
			LivenessEvidenceID: t.liveness, HolderMatchEvidenceID: t.holderMatch, ReuseEvidenceID: evidence.id,
			CredentialDigest:          digestOfSigned(delivery.Credential.Signed),
			PresentationReceiptDigest: digestOfSigned(delivery.PresentationReceipt.Signed),
			DisclosedClaims:           claimNames(delivery),
			RelierPolicyVersion:       req.PolicyVersion,
		},
	}
	out.ExistingLink, _, err = o.links.Of(ctx, req.BlockID, t.issuer, t.lineage)
	return out, err
}

// Subject is the person a delivery is about, for the relier's own duplicate
// reservation before a VERIFIED decision is recorded (§7.2). A LINK_ONLY
// session reserves nothing: the block it names is already the relier's own.
func (o *Onboarding) Subject(ctx context.Context, req Request) (identityblock.Claims, identityblock.LookupSubject, bool, error) {
	_, transferID, err := sessionOf(ctx, o.db, req.TenantID, req.SessionID)
	if err != nil {
		return identityblock.Claims{}, identityblock.LookupSubject{}, false, err
	}
	delivery, err := o.deliveries.Retrieve(ctx, transfer.RetrieveInput{TenantID: req.TenantID,
		InstitutionID: req.InstitutionID, TransferID: transferID, Principal: applierPrincipal,
		CommandID: req.CommandID + ":subject"})
	if err != nil {
		return identityblock.Claims{}, identityblock.LookupSubject{}, false, err
	}
	if delivery.LinkOnly {
		return identityblock.Claims{}, identityblock.LookupSubject{}, true, nil
	}
	claims, lookup := blockClaims(delivery)
	return claims, lookup, false, nil
}

// applierPrincipal is the platform's own identity for the read that builds the
// relier's block. The relier's principal decided; the platform carries it out.
const applierPrincipal = "svc_reuse"

// ApplyIn writes the link and its basis in the caller's unit — the unit that
// has already moved the session to VERIFIED, because the database will not take
// a basis before then (invariant I11).
func (o *Onboarding) ApplyIn(ctx context.Context, u *applier.Unit, p Prepared) (uuid.UUID, error) {
	created, err := o.links.CreateIn(ctx, u, p.Link)
	if err != nil {
		return uuid.Nil, err
	}
	return created.LinkID, nil
}

// Locks are the refs a caller's unit must take before applying: the link this
// presentation extends, if it extends one.
func (o *Onboarding) Locks(p Prepared) []applier.LockRef {
	if p.ExistingLink == uuid.Nil {
		return nil
	}
	return []applier.LockRef{reliance.LockRef(p.Link.TenantID, p.ExistingLink)}
}

// ActivateBlock activates the relier's block with the disclosed claims, before
// the unit that writes the link. A LINK_ONLY session activates nothing: it
// names a block the relier already had.
func (o *Onboarding) ActivateBlock(ctx context.Context, p Prepared) error {
	if p.Version == nil {
		return nil
	}
	return o.blocks.Activate(ctx, *p.Version)
}

// blockClaims are the claims the relier's block holds: exactly what the holder
// disclosed to it, and nothing the relier did not receive. There are no
// document references, because the relier verified no document — its provenance
// is the delivery, recorded in the link's basis.
func blockClaims(d transfer.Delivery) (identityblock.Claims, identityblock.LookupSubject) {
	var claims identityblock.Claims
	for _, c := range d.Claims {
		switch c.Name {
		case identityblock.ClaimLegalName:
			claims.LegalName = c.Value
		case identityblock.ClaimDateOfBirth:
			claims.DateOfBirth = c.Value
		case identityblock.ClaimAddress:
			claims.Address = c.Value
		case identityblock.ClaimNationality:
			claims.Nationality = c.Value
		case identityblock.ClaimSubjectToken:
			claims.SubjectToken = c.Value
		}
	}
	return claims, identityblock.LookupSubject{
		LegalName: claims.LegalName, DateOfBirth: claims.DateOfBirth, SubjectToken: claims.SubjectToken,
	}
}

func claimNames(d transfer.Delivery) []string {
	out := make([]string, 0, len(d.Claims))
	for _, c := range d.Claims {
		out = append(out, c.Name)
	}
	return out
}

func digestOfSigned(raw json.RawMessage) []byte {
	canonical, err := canonjson.Canonicalize(raw)
	if err != nil {
		canonical = raw
	}
	sum := sha256.Sum256(canonical)
	return sum[:]
}

// transferRow is what the link's basis takes from the transfer: every record
// the reliance rests on.
type transferRow struct {
	issuer, lineage, credential uuid.UUID
	consent, authorization      uuid.UUID
	authenticity, validity      uuid.UUID
	liveness, holderMatch       uuid.UUID
}

func (o *Onboarding) transferRow(ctx context.Context, transferID uuid.UUID) (transferRow, error) {
	var t transferRow
	err := o.db.QueryRow(ctx, `
		SELECT issuer_institution_id, credential_lineage_id, credential_id, consent_id, authorization_id,
		       authenticity_evidence_id, validity_evidence_id, liveness_evidence_id, holder_match_evidence_id
		  FROM credential_transfer_sessions WHERE transfer_session_id = $1`, transferID).
		Scan(&t.issuer, &t.lineage, &t.credential, &t.consent, &t.authorization, &t.authenticity, &t.validity,
			&t.liveness, &t.holderMatch)
	if errors.Is(err, pgx.ErrNoRows) {
		return t, fsm.NotFound("transfer %s does not exist", transferID)
	}
	if err != nil {
		return t, fmt.Errorf("reuse: read the transfer the reliance rests on: %w", err)
	}
	return t, nil
}

// intakeEvidence is the CREDENTIAL_REUSE record and what it said about the
// credential: the link's terms come from the evidence that justified them.
type intakeEvidence struct {
	id                   uuid.UUID
	upstreamAssurance    string
	credentialValidUntil string
	holderAssurance      string
}

func (o *Onboarding) reuseEvidence(ctx context.Context, tenantID, sessionID uuid.UUID) (intakeEvidence, []uuid.UUID, error) {
	var (
		e       intakeEvidence
		signals map[string]any
		ids     []uuid.UUID
	)
	err := o.db.QueryRow(ctx, `
		SELECT evidence_id, signals FROM evidence
		 WHERE tenant_id = $1 AND session_id = $2 AND evidence_type = 'CREDENTIAL_REUSE'
		   AND state IN ('ACTIVE', 'CONSUMED')
		 ORDER BY evidence_id DESC LIMIT 1`, tenantID, sessionID).Scan(&e.id, &signals)
	if errors.Is(err, pgx.ErrNoRows) {
		return e, nil, fsm.PreconditionFailed("NO_REUSE_EVIDENCE", "session %s has no intake to rely on", sessionID)
	}
	if err != nil {
		return e, nil, fmt.Errorf("reuse: read the intake's evidence: %w", err)
	}
	str := func(key string) string { s, _ := signals[key].(string); return s }
	e.upstreamAssurance, e.credentialValidUntil = str(SignalUpstreamAssurance), str(SignalCredentialValidUntil)
	e.holderAssurance = str(SignalHolderAssurance)

	rows, err := o.db.Query(ctx, `
		SELECT evidence_id FROM evidence WHERE tenant_id = $1 AND session_id = $2 AND state = 'ACTIVE'
		 ORDER BY evidence_id`, tenantID, sessionID)
	if err != nil {
		return e, nil, fmt.Errorf("reuse: list the session's evidence: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return e, nil, err
		}
		ids = append(ids, id)
	}
	return e, ids, rows.Err()
}
