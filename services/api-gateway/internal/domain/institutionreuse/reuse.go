// Package institutionreuse is reuse without a holder app (Phase 2B, ADR-030).
//
// Apex Bank verified a person on a government-signed document and holds that
// document, its own signed attestation of the verification, and the
// credential. Later the same person opens Nova Finance's app. Nova asks to
// reuse Apex's verification; it never searches Apex and never asks whether the
// person is an Apex customer.
//
// The protocol, in order — each step refuses rather than passes on failure:
//
//  1. Nova's nonce is new: a request cannot be replayed.
//  2. The person proves control of their government identity now: Nova pulls
//     a fresh government-signed document with their consent, and its
//     signature verifies under a key the trust registry lists.
//  3. The person is present now: Nova's fresh short video passes liveness and
//     matches the photo in that government document. This happens before any
//     of Apex's data moves, so a stolen document alone releases nothing.
//  4. uKYC recognises the person — the internal anchor, never shown to Nova.
//  5. uKYC selects Apex's eligible verification: active, valid, attested, held
//     by Apex, on a document whose digest uKYC recorded when Apex verified it.
//  6. uKYC signs a single-use authorization bound to Nova's one-time key, the
//     credential digest, the exact document digest, the anchor commitment and
//     the claim scope.
//  7. Apex's store checks it, and seals the exact document it verified, its
//     attestation, the credential and only the authorized openings to Nova's
//     one-time key. uKYC relays ciphertext it cannot open.
//  8. uKYC signs a receipt of everything it resolved, released and checked.
//
// Nova then verifies the whole chain itself (verifier.VerifyReuse) and, if it
// accepts, tells uKYC so (Accept), which records Nova's own pairwise
// relationship to the anchor.
package institutionreuse

import (
	"bytes"
	"context"
	"crypto/rand"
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
	OutcomeAccepted   = "ACCEPTED"
	OutcomeRejected   = "REJECTED"
)

// Reasons a request ends without a release. None of them is silent.
const (
	ReasonReplayed          = "AUTHORIZATION_REPLAY"
	ReasonSourceUnverified  = "GOVERNMENT_SIGNATURE_INVALID"
	ReasonNoSubject         = "SOURCE_DOCUMENT_NAMES_NO_SUBJECT"
	ReasonLivenessFailed    = "LIVENESS_FAILED"
	ReasonFaceMismatch      = "FACE_DOCUMENT_MISMATCH"
	ReasonNoAnchor          = "IDENTITY_NOT_RESOLVED"
	ReasonNoCredential      = "NO_ELIGIBLE_CREDENTIAL"
	ReasonIssuerUnavailable = "ISSUER_STORE_UNAVAILABLE"
	ReasonIssuerRefused     = "ISSUER_REFUSED_RELEASE"
	ReasonRelierUnavailable = "RELIER_STORE_UNAVAILABLE"
	ReasonCaptureNotFound   = "CAPTURE_NOT_FOUND"
	ReasonCaptureDigest     = "CAPTURE_DIGEST_MISMATCH"
)

// authorizationLifetime bounds how long an issuer's store accepts a release
// authorization: long enough to be relayed, short enough not to be replayed.
const authorizationLifetime = 2 * time.Minute

// Presence is the fresh presence check at the relying institution: liveness on
// its new short video, and a 1:1 match of the live face against the photo the
// verified government document carries. The video stays in the relier's
// capture store; a provider reads it briefly and keeps nothing.
type Presence interface {
	Check(ctx context.Context, in PresenceInput) (PresenceResult, error)
}

// PresenceInput is one fresh capture and the photo it must match.
type PresenceInput struct {
	InstitutionID uuid.UUID
	CaptureRef    string
	CaptureDigest []byte
	// Media is the capture itself, read once from the relier's store.
	Media []byte
	// DocumentPhotoDigest is the photo digest inside the government-signed
	// document, which the government's signature covers.
	DocumentPhotoDigest string
}

// PresenceResult is the provider's answer.
type PresenceResult struct {
	Liveness      verification.Result
	FaceMatch     verification.Result
	ProviderClass verification.ProviderClass
}

// RelyingPolicy says whether a relier accepts an issuer for a purpose. Nil
// accepts every registered issuer.
type RelyingPolicy func(relier uuid.UUID, purpose string, issuer uuid.UUID) bool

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
	presence Presence
	policy   RelyingPolicy
	now      func() time.Time
}

// New builds the service. signer is the platform's presentation_binding key.
func New(db DB, digests *digest.Keyring, verifier *ovd.SourceDocumentVerifier, store institution.Store,
	signer signing.Signer, presence Presence) (*Service, error) {
	if db == nil || digests == nil || verifier == nil || store == nil || signer == nil || presence == nil {
		return nil, errors.New("institutionreuse: the service needs a database, digests, a document verifier, " +
			"institution stores, a signer and a presence check")
	}
	if signer.Purpose() != signing.PurposePresentationBinding {
		return nil, fmt.Errorf("institutionreuse: a %s key cannot sign reuse authorizations", signer.Purpose())
	}
	return &Service{db: db, digests: digests, verifier: verifier, store: store, signer: signer, presence: presence,
		now: time.Now}, nil
}

// WithRelyingPolicy returns a service that selects only issuers the relier's
// policy accepts for the purpose.
func (s *Service) WithRelyingPolicy(p RelyingPolicy) *Service {
	out := *s
	out.policy = p
	return &out
}

// Request is a relying institution asking to reuse a verification.
type Request struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	Purpose       string
	Claims        []string
	// ControlDocument is the government-signed document the relier pulled now,
	// with the person's consent: proof they control the identity today.
	ControlDocument ovd.SourceDocument
	// CaptureRef and CaptureDigest are the relier's fresh short video, in its
	// own capture store.
	CaptureRef    string
	CaptureDigest []byte
	// Nonce is the relier's own; uKYC keeps its digest and signs it back.
	Nonce []byte
	// RecipientKey is the relier's one-time HPKE public key.
	RecipientKey string
	// ConsentArtefact is the consent captured in the relier's app, exactly as
	// recorded.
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

// trail is what a request records, however it ends.
type trail struct {
	requestID                     uuid.UUID
	req                           Request
	claims                        []string
	controlDigest, consent, nonce []byte
	anchorID, issuer, credential  *uuid.UUID
	documentDigest                []byte
	liveness, faceMatch           *string
	expiresAt                     *time.Time
}

func (s *Service) record(ctx context.Context, t trail, outcome, reason string) error {
	var r *string
	if reason != "" {
		r = &reason
	}
	// A refusal names no credential: nothing of the issuer's moved.
	credential := t.credential
	if outcome == OutcomeRefused {
		credential = nil
	}
	_, err := s.db.Exec(ctx, `
		INSERT INTO reuse_requests (request_id, tenant_id, relier_institution_id, purpose_code, requested_claims,
			source_document_digest, control_document_digest, consent_artefact_digest, nonce_digest, capture_ref,
			capture_digest, recipient_key, anchor_id, issuer_institution_id, credential_id, liveness, face_match,
			expires_at, outcome, reason_code)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
		t.requestID, t.req.TenantID, t.req.InstitutionID, t.req.Purpose, t.claims, t.documentDigest, t.controlDigest,
		t.consent, t.nonce, t.req.CaptureRef, t.req.CaptureDigest, t.req.RecipientKey, t.anchorID, t.issuer,
		credential, t.liveness, t.faceMatch, t.expiresAt, outcome, r)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.ConstraintName == "reuse_requests_nonce" {
		return errReplayed
	}
	if err != nil {
		return fmt.Errorf("institutionreuse: record the request: %w", err)
	}
	return nil
}

var errReplayed = errors.New("institutionreuse: the nonce was already used")

// Reuse runs one request.
func (s *Service) Reuse(ctx context.Context, req Request) (Result, error) {
	switch {
	case req.TenantID == uuid.Nil || req.InstitutionID == uuid.Nil:
		return Result{}, errors.New("institutionreuse: a request names its tenant and institution")
	case !purposePattern.MatchString(req.Purpose) || len(req.Claims) == 0:
		return Result{}, errors.New("institutionreuse: a request names a purpose code and the claims it wants")
	case req.RecipientKey == "" || len(req.ConsentArtefact) == 0 || len(req.Nonce) < 16:
		return Result{}, errors.New("institutionreuse: a request carries a one-time key, the consent it rests on and a nonce of 16 bytes or more")
	case req.CaptureRef == "" || len(req.CaptureDigest) != sha256.Size:
		return Result{}, errors.New("institutionreuse: a request carries the fresh capture's reference and SHA-256")
	}
	if _, err := hpke.ParsePublicKey(req.RecipientKey); err != nil {
		return Result{}, fmt.Errorf("institutionreuse: the one-time key: %w", err)
	}
	t := trail{requestID: uuid.Must(uuid.NewV7()), req: req, claims: slices.Clone(req.Claims)}
	slices.Sort(t.claims)
	control := sha256.Sum256(req.ControlDocument.SignedBytes)
	consent := sha256.Sum256(req.ConsentArtefact)
	nonce := sha256.Sum256(req.Nonce)
	t.controlDigest, t.consent, t.nonce = control[:], consent[:], nonce[:]

	end := func(outcome, reason string) (Result, error) {
		if err := s.record(ctx, t, outcome, reason); errors.Is(err, errReplayed) {
			return Result{RequestID: t.requestID, Outcome: OutcomeRefused, Reason: ReasonReplayed}, nil
		} else if err != nil {
			return Result{}, err
		}
		return Result{RequestID: t.requestID, Outcome: outcome, Reason: reason}, nil
	}

	// 1. A new nonce: refused before anything else is done, so a replay never
	// reaches the issuer. The unique index catches a concurrent duplicate.
	var seen bool
	if err := s.db.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM reuse_requests WHERE relier_institution_id = $1 AND nonce_digest = $2)`,
		req.InstitutionID, t.nonce).Scan(&seen); err != nil {
		return Result{}, fmt.Errorf("institutionreuse: check the nonce: %w", err)
	}
	if seen {
		return Result{RequestID: t.requestID, Outcome: OutcomeRefused, Reason: ReasonReplayed}, nil
	}

	// 2. Control of the government identity, now.
	v, err := s.verifier.Verify(ctx, req.ControlDocument)
	if err != nil {
		return Result{}, err
	}
	if v.Result != verification.ResultPass {
		return end(OutcomeRefused, ReasonSourceUnverified)
	}
	if v.Claims.SubjectToken == "" {
		return end(OutcomeRefused, ReasonNoSubject)
	}

	// 3. Presence, now — before anything of Apex's moves. The video is Nova's:
	// read once through Nova's single-use grant, checked against the digest
	// Nova declared, used, and not kept.
	media, err := s.store.FetchCapture(ctx, req.InstitutionID, req.CaptureRef)
	switch {
	case errors.Is(err, institution.ErrUnavailable):
		return end(OutcomeRefused, ReasonRelierUnavailable)
	case err != nil:
		return end(OutcomeRefused, ReasonCaptureNotFound)
	}
	if got := sha256.Sum256(media); !bytes.Equal(got[:], req.CaptureDigest) {
		return end(OutcomeRefused, ReasonCaptureDigest)
	}
	p, err := s.presence.Check(ctx, PresenceInput{InstitutionID: req.InstitutionID, CaptureRef: req.CaptureRef,
		CaptureDigest: req.CaptureDigest, Media: media, DocumentPhotoDigest: v.Claims.PhotoDigest})
	clear(media)
	if err != nil {
		return Result{}, fmt.Errorf("institutionreuse: the presence check: %w", err)
	}
	live, match := string(p.Liveness), string(p.FaceMatch)
	t.liveness, t.faceMatch = &live, &match
	if p.Liveness != verification.ResultPass {
		return end(OutcomeRefused, ReasonLivenessFailed)
	}
	if p.FaceMatch != verification.ResultPass {
		return end(OutcomeRefused, ReasonFaceMismatch)
	}

	// 4. The person, by the government subject identifier.
	anchorID, ok, err := anchor.Resolve(ctx, s.db, s.digests, v.Claims.SubjectToken)
	if err != nil {
		return Result{}, err
	}
	if !ok {
		return end(OutcomeNoEligible, ReasonNoAnchor)
	}
	t.anchorID = &anchorID

	// 5. Apex's eligible verification, and the exact document it was issued on.
	c, err := s.select_(ctx, anchorID, req)
	if errors.Is(err, pgx.ErrNoRows) {
		return end(OutcomeNoEligible, ReasonNoCredential)
	}
	if err != nil {
		return Result{}, err
	}
	t.issuer, t.credential, t.documentDigest = &c.issuer, &c.id, c.documentDigest

	// 6. The release authorization: single-use, short-lived, bound.
	b64 := base64.RawURLEncoding.EncodeToString
	expires := s.now().Add(authorizationLifetime).UTC().Truncate(time.Second)
	t.expiresAt = &expires
	storeNonce := make([]byte, 32)
	if _, err := rand.Read(storeNonce); err != nil {
		return Result{}, err
	}
	auth := portable.ReleaseAuthorizationPayload{
		AuthorizationID: uuid.NewString(), RequestID: t.requestID.String(), CredentialID: c.id.String(),
		CredentialDigest: b64(c.digest), DocumentDigest: b64(c.documentDigest), AnchorCommitment: b64(c.anchor),
		Claims: t.claims, RecipientKey: req.RecipientKey, Nonce: b64(storeNonce), ExpiresAt: expires.Format(time.RFC3339),
	}
	sa, err := signing.Sign(s.signer, signing.CtxReleaseAuthorization, signing.Header{
		Typ: portable.ReleaseAuthorizationHeaderType, KeyID: s.signer.KeyID(), Alg: signing.Ed25519}, auth)
	if err != nil {
		return Result{}, fmt.Errorf("institutionreuse: sign the release authorization: %w", err)
	}

	// 7. Apex releases.
	pkg, err := s.store.Release(ctx, c.issuer, institution.SignedAuthorization{Signed: sa.SignedBytes, Signature: sa.Bytes})
	if err != nil {
		// No fallback to a copy of ours: in this mode there is none.
		if errors.Is(err, institution.ErrUnavailable) {
			return end(OutcomeRefused, ReasonIssuerUnavailable)
		}
		return end(OutcomeRefused, ReasonIssuerRefused)
	}

	// 8. uKYC's receipt.
	receipt, err := signing.Sign(s.signer, signing.CtxReuseReceipt, signing.Header{
		Typ: portable.ReuseReceiptHeaderType, KeyID: s.signer.KeyID(), Alg: signing.Ed25519},
		portable.ReuseReceiptPayload{
			RequestID: t.requestID.String(), AudienceInstitutionID: req.InstitutionID.String(),
			IssuerInstitutionID: c.issuer.String(), PurposeCode: req.Purpose, CredentialDigest: b64(c.digest),
			AttestationDigest: b64(c.attestation), AnchorCommitment: b64(c.anchor), DocumentDigest: b64(c.documentDigest),
			ControlDocumentDigest: b64(t.controlDigest), ConsentArtefactDigest: b64(t.consent), NonceDigest: b64(t.nonce),
			CaptureDigest: b64(req.CaptureDigest), Liveness: live, FaceMatch: match,
			PresenceProviderClass: string(p.ProviderClass), ReleasedClaims: t.claims,
			AuthorizationExpires: expires.Format(time.RFC3339), IssuedAt: s.now().UTC().Format(time.RFC3339),
		})
	if err != nil {
		return Result{}, fmt.Errorf("institutionreuse: sign the reuse receipt: %w", err)
	}
	res, err := end(OutcomeReleased, "")
	if err != nil || res.Outcome != OutcomeReleased {
		return res, err
	}
	res.Package, res.Receipt, res.Binding = pkg, receipt, institution.Binding(auth)
	return res, nil
}

// candidate is one eligible verification.
type candidate struct {
	id, issuer                                  uuid.UUID
	digest, anchor, attestation, documentDigest []byte
}

// select_ is step 5: active, unexpired, held by its issuer, attested, issued by
// another institution the relier's policy accepts, on a document whose digest
// uKYC recorded when the issuer verified it. The newest such credential wins;
// several issuers holding one person is not ambiguity, one anchor is one
// person.
func (s *Service) select_(ctx context.Context, anchorID uuid.UUID, req Request) (candidate, error) {
	var c candidate
	err := s.db.QueryRow(ctx, `
		SELECT c.credential_id, c.institution_id, c.credential_digest, v.version_digest, c.attestation_digest,
		       o.source_document_digest
		  FROM credentials c
		  JOIN identity_blocks b ON b.block_id = c.block_id
		  JOIN identity_block_versions v ON v.block_id = c.block_id AND v.version_no = c.block_version
		  JOIN LATERAL (SELECT o.source_document_digest FROM credential_documents cd
		                  JOIN ovd_records o ON o.ovd_id = cd.ovd_id
		                 WHERE cd.issuance_job_id = c.issuance_job_id AND o.source_document_digest IS NOT NULL
		                 ORDER BY o.verified_at NULLS LAST, o.ovd_id LIMIT 1) o ON true
		 WHERE b.anchor_id = $1 AND c.state = 'ACTIVE' AND c.custody_mode = 'INSTITUTION'
		   AND c.institution_id <> $2 AND c.valid_until > now()
		   AND v.version_digest IS NOT NULL AND c.attestation_digest IS NOT NULL
		 ORDER BY c.issued_at DESC LIMIT 1`, anchorID, req.InstitutionID).
		Scan(&c.id, &c.issuer, &c.digest, &c.anchor, &c.attestation, &c.documentDigest)
	if err != nil {
		return candidate{}, err
	}
	if s.policy != nil && !s.policy(req.InstitutionID, req.Purpose, c.issuer) {
		return candidate{}, pgx.ErrNoRows
	}
	return c, nil
}

// ReasonUnknownRequest refuses an acceptance for a request that was not
// released to this institution.
const ReasonUnknownRequest = "REUSE_REQUEST_NOT_RELEASED"

// Verdict is the relier's own conclusion after verifying the package.
type Verdict struct {
	Accepted bool
	// Reasons are the relier's verifier's reason codes when it rejected.
	Reasons []string
}

// Accept records the relier's verdict. On acceptance uKYC records the relier's
// own pairwise relationship to the anchor — a reference only it is given —
// and nothing of the issuer's: the relier's customer and KYC record are in its
// own systems.
func (s *Service) Accept(ctx context.Context, tenantID, requestID uuid.UUID, v Verdict) (string, error) {
	var (
		inst     uuid.UUID
		anchorID *uuid.UUID
	)
	err := s.db.QueryRow(ctx, `
		SELECT relier_institution_id, anchor_id FROM reuse_requests
		 WHERE request_id = $1 AND tenant_id = $2 AND outcome = 'RELEASED'`, requestID, tenantID).Scan(&inst, &anchorID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && anchorID == nil) {
		return "", fmt.Errorf("%s: %w", ReasonUnknownRequest, pgx.ErrNoRows)
	}
	if err != nil {
		return "", fmt.Errorf("institutionreuse: read the request: %w", err)
	}
	if !v.Accepted {
		reason := "RELIER_REJECTED"
		if len(v.Reasons) > 0 && purposePattern.MatchString(v.Reasons[0]) {
			reason = v.Reasons[0]
		}
		_, err := s.db.Exec(ctx, `UPDATE reuse_requests SET outcome = 'REJECTED', reason_code = $3, accepted_at = now()
			WHERE request_id = $1 AND tenant_id = $2 AND outcome = 'RELEASED'`, requestID, tenantID, reason)
		return "", err
	}
	ref := "rel_" + uuid.NewString()
	if _, err := s.db.Exec(ctx, `
		INSERT INTO anchor_relationships (relationship_ref, anchor_id, institution_id, tenant_id, reuse_request_id)
		VALUES ($1, $2, $3, $4, $5) ON CONFLICT (anchor_id, institution_id) DO NOTHING`,
		ref, *anchorID, inst, tenantID, requestID); err != nil {
		return "", fmt.Errorf("institutionreuse: record the relationship: %w", err)
	}
	if err := s.db.QueryRow(ctx, `SELECT relationship_ref FROM anchor_relationships WHERE anchor_id = $1 AND institution_id = $2`,
		*anchorID, inst).Scan(&ref); err != nil {
		return "", err
	}
	if err := s.rely(ctx, tenantID, requestID, ref); err != nil {
		return "", err
	}
	if _, err := s.db.Exec(ctx, `UPDATE reuse_requests SET outcome = 'ACCEPTED', accepted_at = now()
		WHERE request_id = $1 AND tenant_id = $2 AND outcome = 'RELEASED'`, requestID, tenantID); err != nil {
		return "", err
	}
	return ref, nil
}
