package institutionreuse

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/institution"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
)

// KYC change propagation in institution custody (Phase 2B step 10).
//
// An acceptance records what the relier relied on: the issuer's credential
// lineage, the claims and the consent. When the issuer's credential in that
// lineage is replaced, suspended or revoked, the relier is given a notice. For
// a replacement it collects the successor the same way it got the original —
// a release from the issuer's node, authorized by uKYC, sealed to a one-time
// key of the relier's, under the consent it already holds — and verifies it
// itself. No holder is involved, and uKYC never holds the successor.
//
// The issuer is never told who relies on it: propagation is the platform's,
// and an issuer's node sees an authorization naming a key, not a relier.

// Change kinds and notice states.
const (
	ChangeSuperseded = "SUPERSEDED"
	ChangeSuspended  = "SUSPENDED"
	ChangeRevoked    = "REVOKED"

	NoticePending      = "PENDING"
	NoticeReleased     = "RELEASED"
	NoticeAcknowledged = "ACKNOWLEDGED"
)

// Reasons a change release is refused.
const (
	ReasonNoticeNotFound      = "CHANGE_NOTICE_NOT_FOUND"
	ReasonNoticeNotReleasable = "CHANGE_NOTICE_NOT_RELEASABLE"
	ReasonSuccessorIneligible = "SUCCESSOR_NOT_ELIGIBLE"
)

// rely records, at acceptance, what the relier relied on.
func (s *Service) rely(ctx context.Context, tenantID, requestID uuid.UUID, ref string) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO institution_reliances (reliance_id, tenant_id, relier_institution_id, issuer_institution_id,
			relationship_ref, reuse_request_id, lineage_id, credential_id, purpose_code, claims, consent_artefact_digest)
		SELECT $1, r.tenant_id, r.relier_institution_id, r.issuer_institution_id, $3, r.request_id, c.lineage_id,
		       r.credential_id, r.purpose_code, r.requested_claims, r.consent_artefact_digest
		  FROM reuse_requests r JOIN credentials c ON c.credential_id = r.credential_id
		 WHERE r.request_id = $2 AND r.tenant_id = $4
		ON CONFLICT (relier_institution_id, issuer_institution_id, lineage_id) DO UPDATE
		   SET credential_id = EXCLUDED.credential_id, claims = EXCLUDED.claims,
		       consent_artefact_digest = EXCLUDED.consent_artefact_digest, purpose_code = EXCLUDED.purpose_code,
		       state = 'ACTIVE'`,
		uuid.Must(uuid.NewV7()), requestID, ref, tenantID)
	if err != nil {
		return fmt.Errorf("institutionreuse: record the reliance: %w", err)
	}
	return nil
}

// Propagate finds every active reliance whose credential was replaced,
// suspended or revoked, and gives its relier one notice per change. It is a
// sweep: running it again adds nothing new.
func (s *Service) Propagate(ctx context.Context) (int, error) {
	tag, err := s.db.Exec(ctx, `
		INSERT INTO institution_change_notices (notice_id, reliance_id, tenant_id, change_kind,
			predecessor_credential_id, successor_credential_id)
		SELECT gen_random_uuid(), r.reliance_id, r.tenant_id, 'SUPERSEDED', r.credential_id, n.credential_id
		  FROM institution_reliances r
		  JOIN credentials p ON p.credential_id = r.credential_id
		  JOIN LATERAL (SELECT n.credential_id FROM credentials n
		                 WHERE n.institution_id = r.issuer_institution_id AND n.lineage_id = r.lineage_id
		                   AND n.state = 'ACTIVE' AND n.custody_mode = 'INSTITUTION'
		                   AND n.attestation_digest IS NOT NULL AND n.issued_at > p.issued_at
		                 ORDER BY n.issued_at DESC LIMIT 1) n ON true
		 WHERE r.state = 'ACTIVE'
		UNION ALL
		SELECT gen_random_uuid(), r.reliance_id, r.tenant_id, p.state, r.credential_id, NULL
		  FROM institution_reliances r
		  JOIN credentials p ON p.credential_id = r.credential_id
		 WHERE r.state = 'ACTIVE' AND p.state IN ('SUSPENDED', 'REVOKED')
		   -- A replaced credential is announced as replaced, not as revoked.
		   AND NOT EXISTS (SELECT 1 FROM credentials n
		                    WHERE n.institution_id = r.issuer_institution_id AND n.lineage_id = r.lineage_id
		                      AND n.state = 'ACTIVE' AND n.custody_mode = 'INSTITUTION' AND n.issued_at > p.issued_at)
		ON CONFLICT (reliance_id, predecessor_credential_id, change_kind) DO NOTHING`)
	if err != nil {
		return 0, fmt.Errorf("institutionreuse: propagate changes: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

// Notice is one change offered to a relier.
type Notice struct {
	NoticeID            uuid.UUID
	Kind                string
	State               string
	RelationshipRef     string
	IssuerInstitutionID uuid.UUID
	PurposeCode         string
	CreatedAt           time.Time
}

// Notices lists a relier's change notices, newest first.
func (s *Service) Notices(ctx context.Context, tenantID uuid.UUID, pendingOnly bool, limit int) ([]Notice, error) {
	q, ok := s.db.(interface {
		Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	})
	if !ok {
		return nil, errors.New("institutionreuse: listing notices needs a database that can query")
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := q.Query(ctx, `
		SELECT n.notice_id, n.change_kind, n.state, r.relationship_ref, r.issuer_institution_id, r.purpose_code, n.created_at
		  FROM institution_change_notices n JOIN institution_reliances r ON r.reliance_id = n.reliance_id
		 WHERE n.tenant_id = $1 AND (NOT $2 OR n.state = 'PENDING')
		 ORDER BY n.created_at DESC LIMIT $3`, tenantID, pendingOnly, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Notice
	for rows.Next() {
		var n Notice
		if err := rows.Scan(&n.NoticeID, &n.Kind, &n.State, &n.RelationshipRef, &n.IssuerInstitutionID, &n.PurposeCode,
			&n.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ChangeRequest is a relier collecting the successor a notice offered.
type ChangeRequest struct {
	TenantID uuid.UUID
	NoticeID uuid.UUID
	// Nonce is the relier's own; uKYC signs its digest back.
	Nonce []byte
	// RecipientKey is a fresh one-time HPKE public key of the relier's.
	RecipientKey string
}

// ChangeResult is what the relier receives.
type ChangeResult struct {
	NoticeID uuid.UUID
	Outcome  string
	Reason   string
	Package  hpke.Package
	Receipt  signing.Signature
	Binding  hpke.Binding
}

// ReleaseChange has the issuer release the successor a SUPERSEDED notice
// offered, sealed to the relier's one-time key, and signs uKYC's account of
// it. A notice is released once; the relier acknowledges it after verifying.
func (s *Service) ReleaseChange(ctx context.Context, req ChangeRequest) (ChangeResult, error) {
	res := ChangeResult{NoticeID: req.NoticeID, Outcome: OutcomeRefused}
	if len(req.Nonce) < 16 || req.RecipientKey == "" {
		return res, fmt.Errorf("institutionreuse: a change release needs a nonce of at least 16 bytes and a recipient key")
	}
	nonce := sha256.Sum256(req.Nonce)
	var (
		relier, issuer, predecessor, successor uuid.UUID
		purpose                                string
		claims                                 []string
		consent, predecessorDigest             []byte
	)
	// Claim the notice: PENDING to RELEASED, once.
	err := s.db.QueryRow(ctx, `
		UPDATE institution_change_notices n SET state = 'RELEASED', released_at = now(), nonce_digest = $3
		  FROM institution_reliances r, credentials p
		 WHERE n.notice_id = $1 AND n.tenant_id = $2 AND n.state = 'PENDING' AND n.change_kind = 'SUPERSEDED'
		   AND r.reliance_id = n.reliance_id AND p.credential_id = n.predecessor_credential_id
		RETURNING r.relier_institution_id, r.issuer_institution_id, n.predecessor_credential_id,
		          n.successor_credential_id, r.purpose_code, r.claims, r.consent_artefact_digest, p.credential_digest`,
		req.NoticeID, req.TenantID, nonce[:]).Scan(&relier, &issuer, &predecessor, &successor, &purpose, &claims,
		&consent, &predecessorDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		res.Reason = ReasonNoticeNotReleasable
		var exists bool
		if err := s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM institution_change_notices
			WHERE notice_id = $1 AND tenant_id = $2)`, req.NoticeID, req.TenantID).Scan(&exists); err != nil {
			return res, err
		}
		if !exists {
			return res, fmt.Errorf("%s: %w", ReasonNoticeNotFound, pgx.ErrNoRows)
		}
		return res, nil
	}
	if err != nil {
		return res, fmt.Errorf("institutionreuse: claim the notice: %w", err)
	}
	unclaim := func(reason string) (ChangeResult, error) {
		_, err := s.db.Exec(ctx, `UPDATE institution_change_notices SET state = 'PENDING', released_at = NULL,
			nonce_digest = NULL WHERE notice_id = $1 AND state = 'RELEASED'`, req.NoticeID)
		res.Reason = reason
		return res, err
	}

	var c candidate
	err = s.db.QueryRow(ctx, `
		SELECT c.credential_id, c.institution_id, c.credential_digest, v.version_digest, c.attestation_digest,
		       o.source_document_digest
		  FROM credentials c
		  JOIN identity_block_versions v ON v.block_id = c.block_id AND v.version_no = c.block_version
		  JOIN LATERAL (SELECT o.source_document_digest FROM credential_documents cd
		                  JOIN ovd_records o ON o.ovd_id = cd.ovd_id
		                 WHERE cd.issuance_job_id = c.issuance_job_id AND o.source_document_digest IS NOT NULL
		                 ORDER BY o.verified_at NULLS LAST, o.ovd_id LIMIT 1) o ON true
		 WHERE c.credential_id = $1 AND c.state = 'ACTIVE' AND c.custody_mode = 'INSTITUTION' AND c.valid_until > now()
		   AND v.version_digest IS NOT NULL AND c.attestation_digest IS NOT NULL`, successor).
		Scan(&c.id, &c.issuer, &c.digest, &c.anchor, &c.attestation, &c.documentDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return unclaim(ReasonSuccessorIneligible)
	}
	if err != nil {
		return res, err
	}

	b64 := base64.RawURLEncoding.EncodeToString
	expires := s.now().Add(authorizationLifetime).UTC().Truncate(time.Second)
	storeNonce := make([]byte, 32)
	if _, err := rand.Read(storeNonce); err != nil {
		return res, err
	}
	auth := portable.ReleaseAuthorizationPayload{
		AuthorizationID: uuid.NewString(), RequestID: req.NoticeID.String(), CredentialID: c.id.String(),
		CredentialDigest: b64(c.digest), DocumentDigest: b64(c.documentDigest), AnchorCommitment: b64(c.anchor),
		Claims: claims, RecipientKey: req.RecipientKey, Nonce: b64(storeNonce), ExpiresAt: expires.Format(time.RFC3339),
	}
	sa, err := signing.Sign(s.signer, signing.CtxReleaseAuthorization, signing.Header{
		Typ: portable.ReleaseAuthorizationHeaderType, KeyID: s.signer.KeyID(), Alg: signing.Ed25519}, auth)
	if err != nil {
		return res, fmt.Errorf("institutionreuse: sign the release authorization: %w", err)
	}
	pkg, err := s.store.Release(ctx, issuer, institution.SignedAuthorization{Signed: sa.SignedBytes, Signature: sa.Bytes})
	if err != nil {
		if errors.Is(err, institution.ErrUnavailable) {
			return unclaim(ReasonIssuerUnavailable)
		}
		return unclaim(ReasonIssuerRefused)
	}
	receipt, err := signing.Sign(s.signer, signing.CtxChangeReceipt, signing.Header{
		Typ: portable.ChangeReceiptHeaderType, KeyID: s.signer.KeyID(), Alg: signing.Ed25519},
		portable.ChangeReceiptPayload{
			NoticeID: req.NoticeID.String(), AudienceInstitutionID: relier.String(), IssuerInstitutionID: issuer.String(),
			PurposeCode: purpose, PredecessorCredentialDigest: b64(predecessorDigest), CredentialDigest: b64(c.digest),
			AttestationDigest: b64(c.attestation), AnchorCommitment: b64(c.anchor), DocumentDigest: b64(c.documentDigest),
			ConsentArtefactDigest: b64(consent), NonceDigest: b64(nonce[:]), ReleasedClaims: claims,
			AuthorizationExpires: expires.Format(time.RFC3339), IssuedAt: s.now().UTC().Format(time.RFC3339),
		})
	if err != nil {
		return res, fmt.Errorf("institutionreuse: sign the change receipt: %w", err)
	}
	res.Outcome, res.Package, res.Receipt, res.Binding = OutcomeReleased, pkg, receipt, institution.Binding(auth)
	return res, nil
}

// Acknowledge records that the relier has dealt with a notice. For a
// replacement it has verified and taken the successor, which is what it
// relies on from now on.
func (s *Service) Acknowledge(ctx context.Context, tenantID, noticeID uuid.UUID) error {
	var reliance uuid.UUID
	var successor *uuid.UUID
	err := s.db.QueryRow(ctx, `
		UPDATE institution_change_notices SET state = 'ACKNOWLEDGED', acknowledged_at = now()
		 WHERE notice_id = $1 AND tenant_id = $2
		   AND (state = 'RELEASED' OR (state = 'PENDING' AND change_kind <> 'SUPERSEDED'))
		RETURNING reliance_id, successor_credential_id`, noticeID, tenantID).Scan(&reliance, &successor)
	if errors.Is(err, pgx.ErrNoRows) {
		var exists bool
		if err := s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM institution_change_notices
			WHERE notice_id = $1 AND tenant_id = $2)`, noticeID, tenantID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%s: %w", ReasonNoticeNotFound, pgx.ErrNoRows)
		}
		return fsm.PreconditionFailed(ReasonNoticeNotReleasable,
			"a replacement is acknowledged after it is released, and a notice once")
	}
	if err != nil {
		return err
	}
	if successor != nil {
		_, err = s.db.Exec(ctx, `UPDATE institution_reliances SET credential_id = $2 WHERE reliance_id = $1`,
			reliance, *successor)
	}
	return err
}
