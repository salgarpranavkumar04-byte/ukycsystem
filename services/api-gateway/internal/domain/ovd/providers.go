package ovd

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/institution"
)

// The document stage's three checks (§11.3), as providers the check worker
// runs like any other. Each is a core rule rather than an external service, but
// running them through the same worker means they get the same leases,
// retries, exhaustion and evidence records as everything else — and a check
// type that bypassed the worker would be a check type with different failure
// semantics.
//
// A check's subject reference is the OVD record id.

// Provider ids.
const (
	SignatureProviderID = "core-source-document-signature"
	IntegrityProviderID = "core-document-integrity"
	ExpiryProviderID    = "core-document-expiry"
)

// rulesVersion is recorded as the thresholds version of core document rules.
const rulesVersion = "document-rules-v1"

// coreVersion is recorded as the provider version of core document rules.
const coreVersion = "core-1.0.0"

// documentRow is what the providers read about a record.
type documentRow struct {
	tenantID      uuid.UUID
	institutionID uuid.UUID
	materialID    uuid.UUID
	class         verification.ProviderClass
	documentType  string
	expiry        *time.Time
}

func loadDocument(ctx context.Context, db DB, req verification.ProviderRequest) (uuid.UUID, documentRow, error) {
	ovdID, err := uuid.Parse(req.SubjectRef)
	if err != nil {
		return uuid.Nil, documentRow{}, verification.Permanent(fmt.Errorf("ovd: subject %q is not a document id", req.SubjectRef))
	}

	var (
		row   documentRow
		class string
		mat   *uuid.UUID
	)
	err = db.QueryRow(ctx, `
		SELECT tenant_id, institution_id, material_id, source_provider_class, document_type, document_expiry
		  FROM ovd_records WHERE ovd_id = $1 AND tenant_id = $2`, ovdID, req.TenantID).
		Scan(&row.tenantID, &row.institutionID, &mat, &class, &row.documentType, &row.expiry)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, documentRow{}, verification.Permanent(fmt.Errorf("ovd: document %s does not exist", ovdID))
	}
	if err != nil {
		return uuid.Nil, documentRow{}, fmt.Errorf("ovd: load document: %w", err)
	}
	row.class = verification.ProviderClass(class)
	if mat != nil {
		row.materialID = *mat
	}
	return ovdID, row, nil
}

// serviceAuthz is the purpose of use under which document checks read data.
func serviceAuthz(principal string, row documentRow, req verification.ProviderRequest) keyprovider.DecryptAuthorization {
	return keyprovider.DecryptAuthorization{
		Principal:     principal,
		PrincipalKind: keyprovider.KindService,
		InstitutionID: row.institutionID.String(),
		PurposeOfUse:  keyprovider.UseVerificationProcessing,
		BasisRef:      req.SessionID.String(),
	}
}

func provenance(id string, class verification.ProviderClass) verification.Provenance {
	return verification.Provenance{
		ProviderID: id, ProviderVersion: coreVersion,
		ProviderClass: class, ThresholdsVersion: rulesVersion,
	}
}

func finding(id string, row documentRow, result verification.Result, input []byte, reasons ...string) verification.Finding {
	digest := sha256.Sum256(input)
	return verification.Finding{
		Result:      result,
		ReasonCodes: reasons,
		Provenance:  provenance(id, row.class),
		InputDigest: digest[:],
		ObservedAt:  time.Now().Add(-time.Second),
		ValidFor:    30 * 24 * time.Hour,
	}
}

// ---------------------------------------------------------------- signature

// SignatureProvider checks a document's issuer signature.
type SignatureProvider struct {
	db        DB
	materials *Materials
	verifier  *SourceDocumentVerifier
	principal string
	custody   institution.Store
}

// WithCustody returns a provider that reads documents in institution custody
// back from the institution's store.
func (p *SignatureProvider) WithCustody(store institution.Store) *SignatureProvider {
	out := *p
	out.custody = store
	return &out
}

// NewSignatureProvider builds the provider.
func NewSignatureProvider(db DB, materials *Materials, verifier *SourceDocumentVerifier, principal string) (*SignatureProvider, error) {
	if db == nil || materials == nil || verifier == nil || principal == "" {
		return nil, errors.New("ovd: the signature provider needs a database, materials, a verifier and a principal")
	}
	return &SignatureProvider{db: db, materials: materials, verifier: verifier, principal: principal}, nil
}

// ID implements verification.Provider.
func (p *SignatureProvider) ID() string { return SignatureProviderID }

// Provenance implements verification.Provider. The class is refined per
// document in Evaluate; this is what an exhaustion record carries.
func (p *SignatureProvider) Provenance() verification.Provenance {
	return provenance(SignatureProviderID, verification.ClassUnvalidatedModel)
}

// Evaluate implements verification.Provider.
func (p *SignatureProvider) Evaluate(ctx context.Context, req verification.ProviderRequest) (verification.Finding, error) {
	_, row, err := loadDocument(ctx, p.db, req)
	if err != nil {
		return verification.Finding{}, err
	}

	var raw []byte
	if row.materialID == uuid.Nil && p.custody != nil {
		// Institution custody: read the government-signed document back from
		// the institution's store for the length of this check.
		raw, err = p.custody.Get(ctx, row.institutionID, institution.KindSourceDocument, req.SubjectRef)
	} else {
		raw, err = p.materials.ReadAll(ctx, row.tenantID, row.materialID, serviceAuthz(p.principal, row, req))
	}
	if errors.Is(err, ErrPurged) {
		return verification.Finding{}, verification.Permanent(err)
	}
	if err != nil {
		return verification.Finding{}, err
	}

	var doc SourceDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return finding(SignatureProviderID, row, verification.ResultFail, raw, ReasonDocIntegrityInvalid), nil
	}

	v, err := p.verifier.Verify(ctx, doc)
	if err != nil {
		return verification.Finding{}, err
	}
	f := finding(SignatureProviderID, row, v.Result, doc.SignedBytes, v.ReasonCodes...)
	f.ResponseSignatureStatus = "NOT_SIGNED"
	return f, nil
}

// ---------------------------------------------------------------- expiry

// expiringTypes must carry an expiry. A driving licence without one is not a
// document that never expires; it is a document with a field missing.
var expiringTypes = map[string]bool{"DRIVING_LICENCE": true, "PASSPORT": true}

// ExpiryProvider checks the document has not expired.
type ExpiryProvider struct {
	db  DB
	now func() time.Time
}

// NewExpiryProvider builds the provider.
func NewExpiryProvider(db DB) (*ExpiryProvider, error) {
	if db == nil {
		return nil, errors.New("ovd: the expiry provider needs a database")
	}
	return &ExpiryProvider{db: db, now: time.Now}, nil
}

// ID implements verification.Provider.
func (p *ExpiryProvider) ID() string { return ExpiryProviderID }

// Provenance implements verification.Provider.
func (p *ExpiryProvider) Provenance() verification.Provenance {
	return provenance(ExpiryProviderID, verification.ClassUnvalidatedModel)
}

// Evaluate implements verification.Provider.
func (p *ExpiryProvider) Evaluate(ctx context.Context, req verification.ProviderRequest) (verification.Finding, error) {
	ovdID, row, err := loadDocument(ctx, p.db, req)
	if err != nil {
		return verification.Finding{}, err
	}
	input := []byte("ukyc/document-expiry/v1|" + ovdID.String())

	switch {
	case row.expiry == nil && expiringTypes[row.documentType]:
		return finding(ExpiryProviderID, row, verification.ResultUnknown, input, ReasonDocExpiryMissing), nil
	case row.expiry == nil:
		return finding(ExpiryProviderID, row, verification.ResultPass, input), nil
	}

	today := p.now().UTC().Truncate(24 * time.Hour)
	if row.expiry.Before(today) {
		return finding(ExpiryProviderID, row, verification.ResultFail, input, ReasonDocExpired), nil
	}
	return finding(ExpiryProviderID, row, verification.ResultPass, input), nil
}

// ---------------------------------------------------------------- integrity

// IntegrityProvider checks the claims are internally consistent.
type IntegrityProvider struct {
	db        DB
	records   *Records
	principal string
}

// NewIntegrityProvider builds the provider.
func NewIntegrityProvider(db DB, records *Records, principal string) (*IntegrityProvider, error) {
	if db == nil || records == nil || principal == "" {
		return nil, errors.New("ovd: the integrity provider needs a database, records and a principal")
	}
	return &IntegrityProvider{db: db, records: records, principal: principal}, nil
}

// ID implements verification.Provider.
func (p *IntegrityProvider) ID() string { return IntegrityProviderID }

// Provenance implements verification.Provider.
func (p *IntegrityProvider) Provenance() verification.Provenance {
	return provenance(IntegrityProviderID, verification.ClassUnvalidatedModel)
}

// Evaluate implements verification.Provider.
func (p *IntegrityProvider) Evaluate(ctx context.Context, req verification.ProviderRequest) (verification.Finding, error) {
	ovdID, row, err := loadDocument(ctx, p.db, req)
	if err != nil {
		return verification.Finding{}, err
	}
	claims, err := p.records.ReadClaims(ctx, row.tenantID, ovdID, serviceAuthz(p.principal, row, req))
	if err != nil {
		return verification.Finding{}, err
	}
	input := []byte("ukyc/document-integrity/v1|" + ovdID.String())

	if problem := integrityProblem(claims, row.documentType); problem != "" {
		f := finding(IntegrityProviderID, row, verification.ResultFail, input, ReasonDocIntegrityInvalid)
		f.Signals = map[string]any{"problem": problem}
		return f, nil
	}
	return finding(IntegrityProviderID, row, verification.ResultPass, input), nil
}

// integrityProblem names the first inconsistency, or returns "" when there is
// none. The name is a rule, never a value.
func integrityProblem(c Claims, recordedType string) string {
	switch {
	case c.DocumentType == "" || c.DocumentNumber == "" || c.IssuedOn == "":
		return "REQUIRED_FIELD_MISSING"
	case c.DocumentType != recordedType:
		return "DOCUMENT_TYPE_MISMATCH"
	}
	issued, err := time.Parse("2006-01-02", c.IssuedOn)
	if err != nil {
		return "ISSUED_ON_NOT_A_DATE"
	}
	if issued.After(time.Now().UTC()) {
		return "ISSUED_IN_THE_FUTURE"
	}
	if c.ExpiresOn != "" {
		expires, err := time.Parse("2006-01-02", c.ExpiresOn)
		if err != nil {
			return "EXPIRES_ON_NOT_A_DATE"
		}
		if !expires.After(issued) {
			return "EXPIRES_BEFORE_ISSUED"
		}
	}
	return ""
}
