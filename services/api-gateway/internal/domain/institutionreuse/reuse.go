// Package institutionreuse is reuse without a holder app (Phase 2B, ADR-030).
//
// A relying institution, with its customer in its own app, asks uKYC whether
// that person was already verified elsewhere. It brings the government-signed
// document it pulled with the person's consent. uKYC verifies the government's
// signature, recognises the person by the document's subject identifier,
// chooses an eligible credential, and asks the issuing institution to release
// it — the credential, its receipt and only the authorized openings, sealed to
// the relier's one-time key. uKYC relays the package without being able to
// read it, and signs a receipt saying what it resolved and released.
//
// The relier then checks, itself: the government's signature, the issuing
// institution's signature and registry receipt, that the credential commits to
// exactly the document it holds, the anchor in uKYC's receipt, and the status.
// uKYC's word is never the basis.
package institutionreuse

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/anchor"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/institution"
	"ukyc/services/api-gateway/internal/portable"
)

// Outcomes of a reuse request.
const (
	OutcomeReleased   = "RELEASED"
	OutcomeNoEligible = "NO_ELIGIBLE_VERIFICATION"
	OutcomeRefused    = "REFUSED"
)

// Reasons a request is refused.
const (
	ReasonSourceUnverified = "SOURCE_DOCUMENT_UNVERIFIED"
	ReasonNoSubject        = "SOURCE_DOCUMENT_NAMES_NO_SUBJECT"
	ReasonNoAnchor         = "IDENTITY_NOT_RECOGNISED"
	ReasonNoCredential     = "NO_ELIGIBLE_CREDENTIAL"
)

// authorizationLifetime bounds how long an issuer's store accepts a release
// authorization: long enough to be relayed, short enough not to be replayed.
const authorizationLifetime = 2 * time.Minute

// DB is what the service reads and writes.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Service brokers reuse.
type Service struct {
	db       DB
	digests  *digest.Keyring
	verifier *ovd.SourceDocumentVerifier
	store    institution.Store
	signer   signing.Signer
	now      func() time.Time
}

// New builds the service. signer is the platform's presentation_binding key.
func New(db DB, digests *digest.Keyring, verifier *ovd.SourceDocumentVerifier, store institution.Store,
	signer signing.Signer) (*Service, error) {
	if db == nil || digests == nil || verifier == nil || store == nil || signer == nil {
		return nil, errors.New("institutionreuse: the service needs a database, digests, a document verifier, institution stores and a signer")
	}
	if signer.Purpose() != signing.PurposePresentationBinding {
		return nil, fmt.Errorf("institutionreuse: a %s key cannot sign reuse authorizations", signer.Purpose())
	}
	return &Service{db: db, digests: digests, verifier: verifier, store: store, signer: signer, now: time.Now}, nil
}

// Request is a relying institution asking to reuse a verification.
type Request struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	Purpose       string
	Claims        []string
	// Document is the government-signed document the relier pulled with the
	// person's consent.
	Document ovd.SourceDocument
	// RecipientKey is the relier's one-time HPKE public key.
	RecipientKey string
	// ConsentArtefact is the consent the relier captured in its own app,
	// exactly as recorded; uKYC keeps and signs its digest.
	ConsentArtefact []byte
}

// Result is what the relier receives.
type Result struct {
	RequestID uuid.UUID
	Outcome   string
	Reason    string
	// Package is the issuer's release, sealed to the relier's one-time key.
	Package hpke.Package
	// Receipt is uKYC's signed account of the reuse.
	Receipt signing.Signature
	// Binding is what the package is bound to; the relier opens it with this.
	Binding hpke.Binding
}

var purposePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)

// Reuse runs one request.
func (s *Service) Reuse(ctx context.Context, req Request) (Result, error) {
	switch {
	case req.TenantID == uuid.Nil || req.InstitutionID == uuid.Nil:
		return Result{}, errors.New("institutionreuse: a request names its tenant and institution")
	case !purposePattern.MatchString(req.Purpose) || len(req.Claims) == 0:
		return Result{}, errors.New("institutionreuse: a request names a purpose code and the claims it wants")
	case req.RecipientKey == "" || len(req.ConsentArtefact) == 0:
		return Result{}, errors.New("institutionreuse: a request carries a one-time key and the consent it rests on")
	}
	if _, err := hpke.ParsePublicKey(req.RecipientKey); err != nil {
		return Result{}, fmt.Errorf("institutionreuse: the one-time key: %w", err)
	}
	requestID := uuid.Must(uuid.NewV7())
	docDigest := sha256.Sum256(req.Document.SignedBytes)
	consentDigest := sha256.Sum256(req.ConsentArtefact)
	claims := slices.Clone(req.Claims)
	slices.Sort(claims)

	record := func(outcome, reason string, credentialID *uuid.UUID) error {
		var r *string
		if reason != "" {
			r = &reason
		}
		_, err := s.db.Exec(ctx, `
			INSERT INTO reuse_requests (request_id, tenant_id, relier_institution_id, purpose_code, requested_claims,
				source_document_digest, consent_artefact_digest, credential_id, outcome, reason_code)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			requestID, req.TenantID, req.InstitutionID, req.Purpose, claims, docDigest[:], consentDigest[:],
			credentialID, outcome, r)
		if err != nil {
			return fmt.Errorf("institutionreuse: record the request: %w", err)
		}
		return nil
	}
	refuse := func(outcome, reason string) (Result, error) {
		if err := record(outcome, reason, nil); err != nil {
			return Result{}, err
		}
		return Result{RequestID: requestID, Outcome: outcome, Reason: reason}, nil
	}

	// 1. The government's signature, under the registry-projected trust list.
	v, err := s.verifier.Verify(ctx, req.Document)
	if err != nil {
		return Result{}, err
	}
	if v.Result != verification.ResultPass {
		return refuse(OutcomeRefused, ReasonSourceUnverified)
	}
	if v.Claims.SubjectToken == "" {
		return refuse(OutcomeRefused, ReasonNoSubject)
	}

	// 2. The person, by the document's subject identifier.
	anchorID, ok, err := anchor.Resolve(ctx, s.db, s.digests, v.Claims.SubjectToken)
	if err != nil {
		return Result{}, err
	}
	if !ok {
		return refuse(OutcomeNoEligible, ReasonNoAnchor)
	}

	// 3. An eligible credential: active, held by its issuer, issued by another
	// institution on this very document, and still valid.
	var (
		credentialID, issuer uuid.UUID
		credDigest, anchorC  []byte
	)
	err = s.db.QueryRow(ctx, `
		SELECT c.credential_id, c.institution_id, c.credential_digest, v.version_digest
		  FROM credentials c
		  JOIN identity_blocks b ON b.block_id = c.block_id
		  JOIN identity_block_versions v ON v.block_id = c.block_id AND v.version_no = c.block_version
		 WHERE b.anchor_id = $1 AND c.state = 'ACTIVE' AND c.custody_mode = 'INSTITUTION'
		   AND c.institution_id <> $2 AND c.valid_until > now() AND v.version_digest IS NOT NULL
		   AND EXISTS (SELECT 1 FROM credential_documents cd JOIN ovd_records o ON o.ovd_id = cd.ovd_id
		                WHERE cd.issuance_job_id = c.issuance_job_id AND o.source_document_digest = $3)
		 ORDER BY c.issued_at DESC LIMIT 1`, anchorID, req.InstitutionID, docDigest[:]).
		Scan(&credentialID, &issuer, &credDigest, &anchorC)
	if errors.Is(err, pgx.ErrNoRows) {
		return refuse(OutcomeNoEligible, ReasonNoCredential)
	}
	if err != nil {
		return Result{}, fmt.Errorf("institutionreuse: find a credential: %w", err)
	}

	// 4. The issuer releases, under uKYC's signed authorization.
	auth := portable.ReleaseAuthorizationPayload{
		AuthorizationID: uuid.NewString(), RequestID: requestID.String(), CredentialID: credentialID.String(),
		Claims: claims, RecipientKey: req.RecipientKey,
		ExpiresAt: s.now().Add(authorizationLifetime).UTC().Format(time.RFC3339),
	}
	sa, err := signing.Sign(s.signer, signing.CtxReleaseAuthorization, signing.Header{
		Typ: portable.ReleaseAuthorizationHeaderType, KeyID: s.signer.KeyID(), Alg: signing.Ed25519}, auth)
	if err != nil {
		return Result{}, fmt.Errorf("institutionreuse: sign the release authorization: %w", err)
	}
	pkg, err := s.store.Release(ctx, issuer, institution.SignedAuthorization{Signed: sa.SignedBytes, Signature: sa.Bytes})
	if err != nil {
		return Result{}, fmt.Errorf("institutionreuse: the issuer did not release: %w", err)
	}

	// 5. uKYC's receipt: what it resolved and released, for the relier to check
	// against the credential and its own consent.
	b64 := base64.RawURLEncoding.EncodeToString
	receipt, err := signing.Sign(s.signer, signing.CtxReuseReceipt, signing.Header{
		Typ: portable.ReuseReceiptHeaderType, KeyID: s.signer.KeyID(), Alg: signing.Ed25519},
		portable.ReuseReceiptPayload{
			RequestID: requestID.String(), AudienceInstitutionID: req.InstitutionID.String(), PurposeCode: req.Purpose,
			CredentialDigest: b64(credDigest), AnchorCommitment: b64(anchorC), SourceDocumentDigest: b64(docDigest[:]),
			ConsentArtefactDigest: b64(consentDigest[:]), ReleasedClaims: claims,
			IssuedAt: s.now().UTC().Format(time.RFC3339),
		})
	if err != nil {
		return Result{}, fmt.Errorf("institutionreuse: sign the reuse receipt: %w", err)
	}
	if err := record(OutcomeReleased, "", &credentialID); err != nil {
		return Result{}, err
	}
	return Result{RequestID: requestID, Outcome: OutcomeReleased, Package: pkg, Receipt: receipt,
		Binding: institution.Binding(auth)}, nil
}
