package credential

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/commit"
	"ukyc/services/api-gateway/internal/crypto/envelope"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/institution"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
)

// Claim methods and the holder binding method (04 §14.2).
const (
	MethodOVDSourceSignature = "OVD_SOURCE_SIGNATURE"
	MethodInstitutionOSV     = "INSTITUTION_OSV"
	HolderBindingFace        = "ISSUER_ENROLLED_FACE_1TO1"
	matchMethod              = "LIVE_TO_OVD_PHOTO_1TO1"
)

// DisclosuresSchema names the encrypted disclosure material's layout.
const DisclosuresSchema = "ukyc.credential-disclosures.v1"

// Disclosures is what a credential's commitments open to, kept encrypted under
// the issuer's pii key (C5): each claim's value and salt, and the salts of the
// document and evidence commitments.
type Disclosures struct {
	Schema    string            `json:"schema"`
	Claims    []ClaimOpening    `json:"claims"`
	Documents []DocumentOpening `json:"documents"`
	Evidence  []EvidenceOpening `json:"evidence"`
}

// ClaimOpening opens one claim commitment.
type ClaimOpening struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Salt  string `json:"salt"`
}

// DocumentOpening opens one document commitment. Digest is the SHA-256 of the
// bytes the document's issuer signed, as the commitment covers it (v2;
// ADR-027), and IssuerKeyID the government key that signed them — so a relier
// holding the document checks both against it and the registry.
type DocumentOpening struct {
	OVDID       string `json:"ovd_id"`
	Salt        string `json:"salt"`
	Digest      string `json:"digest"`
	IssuerKeyID string `json:"issuer_key_id,omitempty"`
}

// EvidenceOpening opens one evidence commitment.
type EvidenceOpening struct {
	EvidenceID string `json:"evidence_id"`
	Salt       string `json:"salt"`
}

type documentRow struct {
	id                                 uuid.UUID
	docType, sourceType, providerClass string
	verifiedAt, expiry                 *time.Time
	// sourceDigest is SHA-256 of the issuer-signed bytes; issuerKeyID the
	// government key that signed them.
	sourceDigest []byte
	issuerKeyID  string
}

type evidenceRow struct {
	id                                            uuid.UUID
	typ, result, providerClass, providerID, evCtx string
	modelID, modelVersion                         *string
	observedAt                                    time.Time
}

type holderReference struct {
	id         uuid.UUID
	enrolledAt time.Time
	expiresAt  *time.Time
}

// assemble builds the credential a job will issue, and holds it ready to sign:
// the portable claims and their salted commitments, the document and evidence
// commitments, the encrypted disclosures, a uniformly random status index, and
// the signing object — all in one unit with the job's move to
// PAYLOAD_ASSEMBLED, so a job either has all of them or none.
func (is *Issuer) assemble(ctx context.Context, j job) error {
	p, err := is.policies.Version(j.institution, j.policyVersion)
	if err != nil {
		return err
	}
	iss, ok := p.Issuance()
	if !ok {
		return fail(ReasonIssuanceNotConfigured, "policy %s does not issue", j.policyVersion)
	}
	block, err := identityblock.Load(ctx, is.db, j.tenant, j.block)
	if err != nil {
		return err
	}
	switch {
	case block.State != identityblock.StateActive:
		return fail(ReasonBlockNotActive, "block %s is %s", j.block, block.State)
	case block.CurrentVersionNo != j.blockVersion:
		return fail(ReasonBlockVersionSuperseded, "block %s is at version %d, the job is for %d", j.block, block.CurrentVersionNo, j.blockVersion)
	}
	key, ref, hasRef, err := is.canIssue(ctx, j, iss.RequireHolderBinding)
	if err != nil {
		return err
	}

	claims, err := is.claims.ReadClaims(ctx, j.tenant, j.block, j.blockVersion, keyprovider.DecryptAuthorization{
		Principal: is.opts.ActorID, PrincipalKind: keyprovider.KindService, InstitutionID: j.institution.String(),
		PurposeOfUse: keyprovider.UseIssuanceAssembly, BasisRef: j.id.String(),
	})
	if err != nil {
		return err
	}
	docs, primary, err := is.documents(ctx, j, claims)
	if err != nil {
		return err
	}
	evidence, err := is.evidence(ctx, j)
	if err != nil {
		return err
	}
	var scoringEngine, featureSchema, thresholds string
	if err := is.db.QueryRow(ctx, `
		SELECT coalesce(r.model_version, 'none'), coalesce(r.feature_schema_version, 'none'), coalesce(r.scoring_config_version, 'none')
		  FROM decisions d LEFT JOIN score_results r ON r.score_result_id = d.score_result_id
		 WHERE d.decision_id = $1 AND d.tenant_id = $2`, j.decision, j.tenant).Scan(&scoringEngine, &featureSchema, &thresholds); err != nil {
		return fmt.Errorf("credential: read the decision's provenance: %w", err)
	}
	var now time.Time
	if err := is.db.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
		return fmt.Errorf("credential: read the database clock: %w", err)
	}
	now = now.UTC().Truncate(time.Second)

	// §14.4: the shortest of the policy's lifetime, the block's CDD due date,
	// every document's expiry and the holder reference's.
	validUntil := now.Add(iss.MaxCredentialAge)
	shorten := func(t *time.Time) {
		if t != nil && t.Before(validUntil) {
			validUntil = t.UTC().Truncate(time.Second)
		}
	}
	shorten(block.CDDDueAt)
	for _, d := range docs {
		shorten(d.expiry)
	}
	if hasRef {
		shorten(ref.expiresAt)
	}
	if !validUntil.After(now) {
		return fail(ReasonValidityEmpty, "the credential would expire as it is issued")
	}

	lineage, supersedes, err := is.lineage(ctx, j)
	if err != nil {
		return err
	}
	payload, openings, err := is.draft(j, iss.PortableClaims, claims, primary, docs, evidence, now, validUntil)
	if err != nil {
		return err
	}
	payload.CredentialLineageID = lineage.String()
	if supersedes != uuid.Nil {
		payload.Supersedes = supersedes.String()
	}
	payload.Provenance = portable.Provenance{
		CredentialSchemaVersion: portable.SchemaVersion, PolicyVersion: j.policyVersion,
		ScoringEngineVersion: scoringEngine, FeatureSchemaVersion: featureSchema, ThresholdsVersion: thresholds,
		ModelVersions: modelVersions(evidence),
	}
	if hasRef {
		days := 0
		if ref.expiresAt != nil {
			days = int(ref.expiresAt.Sub(ref.enrolledAt).Hours() / 24)
		}
		payload.HolderBinding = &portable.HolderBinding{Method: HolderBindingFace,
			EnrolledAt: ref.enrolledAt.UTC().Truncate(time.Second).Format(time.RFC3339), ReferenceMaxAgeDays: days,
			EnrollmentAssurance: portable.AL2}
	}

	credentialID := uuid.New()
	payload.CredentialID = credentialID.String()
	// The anchor this credential is issued from: the block version's digest,
	// when the version was written as an anchor (ADR-029).
	var anchor []byte
	if err := is.db.QueryRow(ctx, `
		SELECT version_digest FROM identity_block_versions WHERE block_id = $1 AND version_no = $2`,
		j.block, j.blockVersion).Scan(&anchor); err != nil {
		return fmt.Errorf("credential: read the block's anchor: %w", err)
	}
	if len(anchor) == sha256.Size {
		payload.AnchorCommitment = base64.RawURLEncoding.EncodeToString(anchor)
	}
	var (
		sealed  []byte
		wrapped keyprovider.WrappedDEK
	)
	if is.custody != nil {
		if err := is.putOpenings(ctx, j, credentialID.String(), openings); err != nil {
			return err
		}
	} else if sealed, wrapped, err = is.seal(ctx, j, openings); err != nil {
		return err
	}

	return is.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, jobLock(j)); err != nil {
			return err
		}
		tx := u.Tx()
		listID, index, err := is.allocate(ctx, tx, j)
		if err != nil {
			return err
		}
		payload.Status = portable.StatusRef{ListID: listID, Index: index}
		signed, err := signing.Build(signing.CtxCredential, signing.Header{
			Typ: portable.HeaderType, IssuerInstitutionID: j.institution.String(), KeyID: key.KeyID, Alg: signing.Ed25519,
		}, payload)
		if err != nil {
			return fmt.Errorf("credential: build the signing object: %w", err)
		}
		digest := sha256.Sum256(signed)

		if is.custody == nil {
			if _, err := tx.Exec(ctx, `
				INSERT INTO wrapped_deks (dek_id, owner_institution_id, purpose, kek_id, kek_version, wrap_nonce, wrapped_key)
				VALUES ($1,$2,$3,$4,$5,$6,$7)`, wrapped.DEKID, j.institution, string(wrapped.Purpose), wrapped.KEKID,
				wrapped.KEKVersion, wrapped.WrapNonce, wrapped.WrappedKey); err != nil {
				return fmt.Errorf("credential: record the disclosure key: %w", err)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO credential_disclosures (issuance_job_id, credential_id, tenant_id, disclosures_ct, dek_id)
				VALUES ($1,$2,$3,$4,$5)`, j.id, credentialID, j.tenant, sealed, wrapped.DEKID); err != nil {
				return fmt.Errorf("credential: record disclosures: %w", err)
			}
		}
		for i, d := range docs {
			c, _ := decodeDigest(payload.DocumentCommitments[i])
			if _, err := tx.Exec(ctx, `INSERT INTO credential_documents (issuance_job_id, ovd_id, commitment) VALUES ($1,$2,$3)`,
				j.id, d.id, c); err != nil {
				return fmt.Errorf("credential: record a document commitment: %w", err)
			}
		}
		for i, e := range evidence {
			c, _ := decodeDigest(payload.EvidenceCommitments[i])
			if _, err := tx.Exec(ctx, `INSERT INTO credential_evidence (issuance_job_id, evidence_id, commitment) VALUES ($1,$2,$3)`,
				j.id, e.id, c); err != nil {
				return fmt.Errorf("credential: record an evidence commitment: %w", err)
			}
		}
		var supersedesCol, referenceCol any
		if supersedes != uuid.Nil {
			supersedesCol = supersedes
		}
		if hasRef {
			referenceCol = ref.id
		}
		_, err = applier.ApplyIn(ctx, u, applier.Change[JobState]{
			Machine: JobMachine, Table: "issuance_jobs", IDColumn: "issuance_job_id", ID: j.id, TenantID: j.tenant,
			Columns: map[string]any{
				"credential_id": credentialID, "lineage_id": lineage, "supersedes": supersedesCol, "key_id": key.KeyID,
				"signing_object": signed, "credential_digest": digest[:], "status_list_id": listID, "status_index": index,
				"valid_until": validUntil, "holder_reference_id": referenceCol, "attempts": 0, "next_attempt_at": applier.Now,
			},
			Command: applier.Command{Trigger: TriggerAssemble, Actor: is.service(), CommandID: "assemble:" + j.id.String(),
				PolicyVersion: j.policyVersion,
				Payload: map[string]any{"credential_id": credentialID.String(), "key_id": key.KeyID, "status_list_id": listID,
					"claims": len(payload.Assurance.Claims), "documents": len(docs), "evidence": len(evidence)}},
		})
		return err
	})
}

// draft builds the payload's claims, summaries and commitments, drawing a
// fresh salt for every one of them, and the openings to keep encrypted.
//
// A block does not record which document each claim came from; it derives
// them from its primary document, so each claim takes that document's method:
// a source-signed document with live-person evidence is AL2 (§14.2), anything
// less AL1.
func (is *Issuer) draft(j job, portableClaims []string, claims identityblock.Claims, primary documentRow, docs []documentRow,
	evidence []evidenceRow, now, validUntil time.Time) (portable.Payload, Disclosures, error) {
	openings := Disclosures{Schema: DisclosuresSchema, Claims: []ClaimOpening{}, Documents: []DocumentOpening{}, Evidence: []EvidenceOpening{}}
	values := map[string]string{
		identityblock.ClaimLegalName: claims.LegalName, identityblock.ClaimDateOfBirth: claims.DateOfBirth,
		identityblock.ClaimAddress: claims.Address, identityblock.ClaimNationality: claims.Nationality,
		identityblock.ClaimSubjectToken: claims.SubjectToken,
	}
	method, level := MethodInstitutionOSV, portable.AL1
	if primary.sourceType == "SIGNED_SOURCE_PULL" {
		method = MethodOVDSourceSignature
		if passed(evidence, "LIVENESS") != nil && passed(evidence, "IDENTITY_MATCH") != nil {
			level = portable.AL2
		}
	}
	if primary.verifiedAt == nil {
		return portable.Payload{}, Disclosures{}, fail(ReasonDocumentUnavailable, "the primary document %s was never verified", primary.id)
	}
	verifiedAt := primary.verifiedAt.UTC().Truncate(time.Second).Format(time.RFC3339)

	payload := portable.Payload{
		Schema: portable.Schema, Environment: is.opts.Env,
		IssuedAt: now.Format(time.RFC3339), ValidFrom: now.Format(time.RFC3339), ValidUntil: validUntil.Format(time.RFC3339),
		EvidenceBasis:       portable.BasisDirect,
		Assurance:           portable.Assurance{OverallLevel: level, Claims: []portable.ClaimAssurance{}},
		DocumentCommitments: []string{}, EvidenceCommitments: []string{},
	}
	for _, name := range portableClaims {
		v := values[name]
		if v == "" {
			continue
		}
		c, salt, err := commit.New(name, v)
		if err != nil {
			return portable.Payload{}, Disclosures{}, err
		}
		payload.Assurance.Claims = append(payload.Assurance.Claims, portable.ClaimAssurance{
			Name: name, Level: level, Methods: []string{method}, VerifiedAt: verifiedAt, Commitment: commit.EncodeDigest(c.Digest),
		})
		openings.Claims = append(openings.Claims, ClaimOpening{Name: name, Value: v, Salt: commit.EncodeSalt(salt)})
	}
	if len(payload.Assurance.Claims) == 0 {
		return portable.Payload{}, Disclosures{}, fail(ReasonNoPortableClaims, "block %s holds none of the policy's portable claims", j.block)
	}

	types, classes := []string{}, []string{}
	for _, d := range docs {
		salt, err := commit.NewSalt()
		if err != nil {
			return portable.Payload{}, Disclosures{}, err
		}
		c, err := commit.Document(salt, d.sourceDigest)
		if err != nil {
			return portable.Payload{}, Disclosures{}, err
		}
		payload.DocumentCommitments = append(payload.DocumentCommitments, commit.EncodeDigest(c))
		openings.Documents = append(openings.Documents, DocumentOpening{OVDID: d.id.String(), Salt: commit.EncodeSalt(salt),
			Digest: commit.EncodeDigest(d.sourceDigest), IssuerKeyID: d.issuerKeyID})
		if !slices.Contains(types, d.docType) {
			types = append(types, d.docType)
		}
		if !slices.Contains(classes, d.providerClass) {
			classes = append(classes, d.providerClass)
		}
	}
	sort.Strings(types)
	sort.Strings(classes)
	payload.VerificationSummary.Document = portable.DocumentSummary{Result: "PASS", OVDTypes: types, ProviderClasses: classes}
	if e := passed(evidence, "LIVENESS"); e != nil {
		payload.VerificationSummary.InitialLiveness = &portable.LivenessSummary{Result: "PASS", Context: e.evCtx,
			ProviderClass: e.providerClass, ObservedAt: e.observedAt.UTC().Truncate(time.Second).Format(time.RFC3339)}
	}
	if e := passed(evidence, "IDENTITY_MATCH"); e != nil {
		payload.VerificationSummary.IdentityMatch = &portable.MatchSummary{Result: "PASS", Method: matchMethod, ProviderClass: e.providerClass}
	}

	for _, e := range evidence {
		salt, err := commit.NewSalt()
		if err != nil {
			return portable.Payload{}, Disclosures{}, err
		}
		model := e.providerID
		if e.modelID != nil {
			model = *e.modelID
		}
		c, err := commit.Evidence(salt, commit.EvidenceCore{
			EvidenceID: e.id.String(), CheckType: e.typ, Result: e.result, ProviderClass: e.providerClass, ModelID: model,
			ObservedAt: e.observedAt.UTC().Format(time.RFC3339Nano),
		})
		if err != nil {
			return portable.Payload{}, Disclosures{}, err
		}
		payload.EvidenceCommitments = append(payload.EvidenceCommitments, commit.EncodeDigest(c))
		openings.Evidence = append(openings.Evidence, EvidenceOpening{EvidenceID: e.id.String(), Salt: commit.EncodeSalt(salt)})
	}
	return payload, openings, nil
}

// canIssue is §30.12's request preconditions, which assembly re-checks: the
// issuer ACTIVE in the registry and able to issue, an ACTIVE credential_signing
// key in this environment, and — when policy requires it — the block's ACTIVE
// holder reference. It returns the key and the reference.
func (is *Issuer) canIssue(ctx context.Context, j job, requireHolderBinding bool) (trust.KeyRow, holderReference, bool, error) {
	inst, registry, err := trust.LoadInstitution(ctx, is.db, j.institution)
	if err != nil && !fsm.IsCode(err, fsm.CodeNotFound) {
		return trust.KeyRow{}, holderReference{}, false, err
	}
	if err != nil || registry != is.opts.RegistryID || inst.State != institution.StateActive || !inst.CanIssue {
		return trust.KeyRow{}, holderReference{}, false,
			fail(ReasonIssuerCannotIssue, "institution %s may not issue in registry %s", j.institution, is.opts.RegistryID)
	}
	key, ok, err := trust.ActiveKey(ctx, is.db, is.opts.RegistryID, j.institution, signing.PurposeCredentialSigning)
	switch {
	case err != nil:
		return trust.KeyRow{}, holderReference{}, false, err
	case !ok:
		return trust.KeyRow{}, holderReference{}, false,
			fail(ReasonNoActiveKey, "institution %s has no ACTIVE credential_signing key", j.institution)
	case key.Environment != is.opts.Env:
		return trust.KeyRow{}, holderReference{}, false,
			fail(ReasonKeyEnvMismatch, "key %s is a %s key; this deployment is %s", key.KeyID, key.Environment, is.opts.Env)
	}
	ref, hasRef, err := is.holderReference(ctx, j)
	if err != nil {
		return trust.KeyRow{}, holderReference{}, false, err
	}
	if requireHolderBinding && !hasRef {
		return trust.KeyRow{}, holderReference{}, false,
			fail(ReasonNoHolderReference, "block %s has no ACTIVE holder biometric reference", j.block)
	}
	return key, ref, hasRef, nil
}

// passed is the latest PASS evidence of a type, or nil.
func passed(evidence []evidenceRow, typ string) *evidenceRow {
	var out *evidenceRow
	for i := range evidence {
		e := &evidence[i]
		if e.typ == typ && e.result == "PASS" && (out == nil || e.observedAt.After(out.observedAt)) {
			out = e
		}
	}
	return out
}

func modelVersions(evidence []evidenceRow) []string {
	out := []string{}
	for _, e := range evidence {
		if e.modelID == nil {
			continue
		}
		v := *e.modelID
		if e.modelVersion != nil {
			v += "@" + *e.modelVersion
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

// documents reads the block's documents, sorted by id, and the primary one.
// Each is committed to by its material's keyed digest: issuance may open pii
// keys only (§22.7), so it cannot read a document to hash it, and an unkeyed
// hash of a document would let two institutions holding the same file
// recognise each other's customer.
func (is *Issuer) documents(ctx context.Context, j job, claims identityblock.Claims) ([]documentRow, documentRow, error) {
	ids := make([]uuid.UUID, 0, len(claims.OVDReferences))
	var primaryID uuid.UUID
	for _, r := range claims.OVDReferences {
		ids = append(ids, r.OVDID)
		if r.Primary {
			primaryID = r.OVDID
		}
	}
	rows, err := is.db.Query(ctx, `
		SELECT o.ovd_id, o.document_type, o.source_type, o.source_provider_class, o.verified_at,
		       o.document_expiry::timestamptz, o.source_document_digest, coalesce(o.document_issuer_key_id, '')
		  FROM ovd_records o
		 WHERE o.tenant_id = $1 AND o.ovd_id = ANY($2)
		 ORDER BY o.ovd_id`, j.tenant, ids)
	if err != nil {
		return nil, documentRow{}, fmt.Errorf("credential: read documents: %w", err)
	}
	defer rows.Close()
	var (
		docs    []documentRow
		primary documentRow
	)
	for rows.Next() {
		var d documentRow
		if err := rows.Scan(&d.id, &d.docType, &d.sourceType, &d.providerClass, &d.verifiedAt, &d.expiry,
			&d.sourceDigest, &d.issuerKeyID); err != nil {
			return nil, documentRow{}, err
		}
		// A v2 credential commits to the SHA-256 of what the government signed
		// (ADR-027). A document received before that was recorded has nothing a
		// relier could check the commitment against, so it is refused rather
		// than committed to under the old, platform-keyed digest.
		if len(d.sourceDigest) != sha256.Size || d.issuerKeyID == "" {
			return nil, documentRow{}, fail(ReasonDocumentUnavailable,
				"document %s has no source digest to commit to; it predates ADR-027 and must be received again", d.id)
		}
		if d.id == primaryID {
			primary = d
		}
		docs = append(docs, d)
	}
	if err := rows.Err(); err != nil {
		return nil, documentRow{}, err
	}
	if len(docs) != len(ids) || primary.id == uuid.Nil {
		return nil, documentRow{}, fail(ReasonDocumentUnavailable, "block %s names documents that are not there", j.block)
	}
	return docs, primary, nil
}

// evidence reads the evidence the block version rests on, sorted by id.
func (is *Issuer) evidence(ctx context.Context, j job) ([]evidenceRow, error) {
	rows, err := is.db.Query(ctx, `
		SELECT e.evidence_id, e.evidence_type, e.result, e.provider_class, e.provider_id, e.context, e.model_id,
		       e.model_version, e.observed_at
		  FROM identity_block_versions v JOIN evidence e ON e.evidence_id = ANY(v.evidence_ids) AND e.tenant_id = v.tenant_id
		 WHERE v.block_id = $1 AND v.version_no = $2 AND v.tenant_id = $3
		 ORDER BY e.evidence_id`, j.block, j.blockVersion, j.tenant)
	if err != nil {
		return nil, fmt.Errorf("credential: read evidence: %w", err)
	}
	defer rows.Close()
	var out []evidenceRow
	for rows.Next() {
		var e evidenceRow
		if err := rows.Scan(&e.id, &e.typ, &e.result, &e.providerClass, &e.providerID, &e.evCtx, &e.modelID, &e.modelVersion, &e.observedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (is *Issuer) holderReference(ctx context.Context, j job) (holderReference, bool, error) {
	var r holderReference
	err := is.db.QueryRow(ctx, `
		SELECT reference_id, enrolled_at, expires_at FROM holder_biometric_references
		 WHERE tenant_id = $1 AND block_id = $2 AND state = 'ACTIVE'
		 ORDER BY enrolled_at DESC LIMIT 1`, j.tenant, j.block).Scan(&r.id, &r.enrolledAt, &r.expiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return holderReference{}, false, nil
	}
	if err != nil {
		return holderReference{}, false, fmt.Errorf("credential: read the holder reference: %w", err)
	}
	return r, true, nil
}

// lineage continues the lineage of the block's latest credential, naming it
// as the one superseded (§14.5), or starts a new one. The predecessor may
// already be REVOKED — by a material change — and then stays so; completion
// supersedes it only if it is still ACTIVE or SUSPENDED.
func (is *Issuer) lineage(ctx context.Context, j job) (uuid.UUID, uuid.UUID, error) {
	var lineage, previous uuid.UUID
	err := is.db.QueryRow(ctx, `
		SELECT lineage_id, credential_id FROM credentials
		 WHERE tenant_id = $1 AND block_id = $2
		 ORDER BY issued_at DESC, credential_id LIMIT 1`, j.tenant, j.block).Scan(&lineage, &previous)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.New(), uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, uuid.Nil, fmt.Errorf("credential: read the block's standing credential: %w", err)
	}
	return lineage, previous, nil
}

// seal encrypts the openings under a fresh key wrapped by the issuer's pii
// KEK, bound to this job.
func (is *Issuer) seal(ctx context.Context, j job, d Disclosures) ([]byte, keyprovider.WrappedDEK, error) {
	plaintext, err := canonjson.Marshal(d)
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, fmt.Errorf("credential: canonicalise disclosures: %w", err)
	}
	defer clear(plaintext)
	dek, err := envelope.NewDEK()
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, err
	}
	defer clear(dek)
	dekID := "dek_" + uuid.NewString()
	sealed, err := envelope.Seal(dek, DisclosuresAAD(j.tenant, j.institution, j.id, dekID), plaintext)
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, fmt.Errorf("credential: encrypt disclosures: %w", err)
	}
	encoded, err := sealed.Encode()
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, err
	}
	wrapped, err := is.keys.WrapDEK(ctx, j.institution.String(), keyprovider.PurposePII, dekID, dek)
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, fmt.Errorf("credential: wrap the disclosure key: %w", err)
	}
	return encoded, wrapped, nil
}

// DisclosuresAAD binds a job's disclosures to the job, its institution and its
// key.
func DisclosuresAAD(tenantID, institutionID, jobID uuid.UUID, dekID string) envelope.DataAAD {
	return envelope.DataAAD{TenantID: tenantID.String(), InstitutionID: institutionID.String(), ObjectType: "credential_disclosures",
		ObjectID: jobID.String(), Field: "disclosures", SchemaVersion: 1, DEKID: dekID}
}

// allocate takes a uniformly random unused index in the institution's open
// status list, opening a new list when none is below the fill threshold
// (08 §25.2). Random, so an index says nothing about when a credential was
// issued or what was issued next to it.
func (is *Issuer) allocate(ctx context.Context, tx pgx.Tx, j job) (string, int, error) {
	var (
		listID string
		size   int
	)
	err := tx.QueryRow(ctx, `
		SELECT list_id, size FROM status_lists
		 WHERE institution_id = $1 AND allocated < floor(size * $2::float8)
		 ORDER BY created_at DESC, list_id LIMIT 1 FOR UPDATE`, j.institution, is.opts.ListFill).Scan(&listID, &size)
	if errors.Is(err, pgx.ErrNoRows) {
		listID, size = "sl-"+uuid.NewString(), is.opts.ListSize
		if _, err := tx.Exec(ctx, `INSERT INTO status_lists (list_id, tenant_id, institution_id, size) VALUES ($1,$2,$3,$4)`,
			listID, j.tenant, j.institution, size); err != nil {
			return "", 0, fmt.Errorf("credential: open a status list: %w", err)
		}
	} else if err != nil {
		return "", 0, fmt.Errorf("credential: find the open status list: %w", err)
	}
	for range 64 {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(size)))
		if err != nil {
			return "", 0, fmt.Errorf("credential: draw a status index: %w", err)
		}
		index := int(n.Int64())
		tag, err := tx.Exec(ctx, `
			INSERT INTO status_list_allocations (list_id, status_index, issuance_job_id) VALUES ($1,$2,$3)
			ON CONFLICT (list_id, status_index) DO NOTHING`, listID, index, j.id)
		if err != nil {
			return "", 0, fmt.Errorf("credential: allocate a status index: %w", err)
		}
		if tag.RowsAffected() == 1 {
			if _, err := tx.Exec(ctx, `UPDATE status_lists SET allocated = allocated + 1 WHERE list_id = $1`, listID); err != nil {
				return "", 0, fmt.Errorf("credential: count the allocation: %w", err)
			}
			return listID, index, nil
		}
	}
	// Below the fill threshold, 64 draws all landing on used indexes has a
	// probability under 0.8^64: something else is wrong.
	return "", 0, fmt.Errorf("credential: no free index found in status list %s", listID)
}

func decodeDigest(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
