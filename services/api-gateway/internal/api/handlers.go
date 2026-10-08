package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
	"ukyc/services/api-gateway/internal/domain/institutionreuse"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/holderdevice"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/kycchange"
	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/httpapi"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/checkpoint"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/webhook"
)

// DB is what the read models query.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// SourceFetchTimeout bounds a pull from a document source inside a request.
//
// It must end well inside the HTTP server's write timeout. When the two were
// equal, a source that never answered produced the right 503 one moment after
// the server had already closed the connection, and the caller saw a dropped
// connection instead of a retryable error (found by the Sprint 1.3 system run).
const SourceFetchTimeout = 5 * time.Second

// DocumentSource is a signed-document source the holder consented to pull
// from (DigiLocker-like). The development binary wires the stand-in; the
// gateway itself never imports one.
type DocumentSource interface {
	Fetch(ctx context.Context, consentCode, subjectRef, documentType string) (ovd.SourceDocument, error)
	// IssuerID names the source in the DOCUMENT_ISSUER trust list.
	IssuerID() string
	// ProviderClass is carried onto every finding derived from its documents.
	ProviderClass() verification.ProviderClass
}

// Deps are the services behind the API.
type Deps struct {
	DB           DB
	Orchestrator *onboarding.Orchestrator
	Consents     *consent.Consents
	Records      *ovd.Records
	Blocks       *identityblock.Blocks
	Checkpoints  *checkpoint.Issuer
	Source       DocumentSource

	// Governance and Registry serve the trust registry routes (Phase 1B).
	Governance *trust.Governance
	Registry   *trust.Log
	// Issuer and Statuses serve the credential routes (Phase 1B). Issuer is
	// nil on a gateway that does not issue.
	Issuer   *credential.Issuer
	Statuses *credential.Statuses
	// Transfers serves the credential transfer and the holder channel, and
	// Deliveries hands a relier what it was authorized to receive.
	Transfers  *transfer.Service
	Deliveries *transfer.Deliveries
	// Notices are what an institution has been told about its own records, and
	// Links its own reliance graph. App applies a link's lifecycle changes.
	Notices *reliance.Notices
	Links   *reliance.Links
	App     *applier.Applier
	// Changes records an institution's KYC changes to its own customers, and
	// Propagations is the inbox of what the institutions it relied on changed.
	Changes      *kycchange.Changes
	Propagations *kycchange.Propagations
	// Devices are the holders' own device keys (P2.4). Nil on a deployment
	// that does not offer them, where the four device routes answer
	// DEPENDENCY_UNAVAILABLE rather than pretending.
	Devices *holderdevice.Keys
	// Webhooks are an institution's own endpoints (P2.3). Nil where the
	// deployment offers none, and the routes say so.
	Webhooks *webhook.Endpoints
	// Evidence withdraws an institution's own findings, and ReviewTasks are
	// the questions a withdrawal asks (P2.9, R-24).
	Evidence    *verification.Checks
	ReviewTasks *reliance.ReviewTasks
	// Reuse brokers institution-driven reuse (Phase 2B, ADR-030). Nil where
	// institutions do not hold their own data.
	Reuse *institutionreuse.Service
	// HolderFrozen refuses new holder-mediated transfers: set where
	// institutions hold their own data (Phase 2B step 11).
	HolderFrozen bool
}

// Handlers implements the generated server interface, except the health check.
type Handlers struct {
	deps Deps
}

// New builds the handlers. With no dependencies every route answers
// DEPENDENCY_UNAVAILABLE, so a gateway started without its domain wiring still
// serves its health check and refuses everything else explicitly.
func New(deps Deps) *Handlers { return &Handlers{deps: deps} }

func (h *Handlers) ready() error {
	d := h.deps
	if d.DB == nil || d.Orchestrator == nil || d.Consents == nil || d.Records == nil || d.Blocks == nil || d.Checkpoints == nil {
		return httpapi.Errorf(httpapi.CodeDependencyUnavailable, "the onboarding services are not configured")
	}
	return nil
}

// caller is the authenticated principal and the institution it acts for.
type caller struct {
	auth.Principal
	institutionID uuid.UUID
}

func (h *Handlers) caller(ctx context.Context) (caller, error) {
	if err := h.ready(); err != nil {
		return caller{}, err
	}
	p, ok := httpapi.PrincipalFrom(ctx)
	if !ok {
		return caller{}, httpapi.Errorf(httpapi.CodeUnauthenticated, "a tenant API key is required")
	}
	if p.InstitutionID == nil {
		return caller{}, httpapi.Errorf(httpapi.CodeForbidden, "this principal does not act for an institution")
	}
	return caller{Principal: p, institutionID: *p.InstitutionID}, nil
}

// command derives a domain command id from the request's Idempotency-Key. A
// retry after a crash that lost the idempotency record then replays the domain
// command instead of performing it twice.
func (c caller) command(idempotencyKey, what string) string {
	return fmt.Sprintf("api:%s:%s:%s", c.ID, idempotencyKey, what)
}

func (c caller) reviewAuthz(basis uuid.UUID, ctx context.Context) keyprovider.DecryptAuthorization {
	return keyprovider.DecryptAuthorization{
		Principal: c.AuditID(), PrincipalKind: keyprovider.KindInstitution, InstitutionID: c.institutionID.String(),
		PurposeOfUse: keyprovider.UseCDDReview, BasisRef: basis.String(), RequestID: httpapi.RequestIDFrom(ctx),
	}
}

// notFound hides whether a resource exists for another tenant.
func notFound(what string) error {
	return fsm.NotFound("%s does not exist", what)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func ptr[T any](v T) *T { return &v }

func optString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func optTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func isNoRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }
