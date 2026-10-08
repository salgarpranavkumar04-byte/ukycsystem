package agent

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/portable"
)

// A context the agent has no schema for is refused. That is what keeps the
// agent from being a signing oracle: it signs only artefacts it can read, and
// only fields of the right shape (§20.3).

// schema validates one context's payload for an agent in a given mode.
type schema struct {
	// typ is the header type the context must carry.
	typ   string
	modes []Mode
	check func(cfg Config, payload json.RawMessage) error
}

var schemas = map[signing.Context]schema{
	signing.CtxRegistryEntry:      {typ: "RegistryEntry", modes: []Mode{ModeTrust}, check: checkRegistryEntry},
	signing.CtxRegistryCheckpoint: {typ: "RegistryCheckpoint", modes: []Mode{ModeTrust}, check: checkRegistryCheckpoint},
	signing.CtxAuditCheckpoint:    {typ: "AuditCheckpoint", modes: []Mode{ModeTrust}, check: checkAuditCheckpoint},
	signing.CtxInstitutionCosign:  {typ: signing.HeaderCosign, modes: []Mode{ModeInstitution}, check: checkInstitutionCosign},
	signing.CtxHPKEKeyBinding: {typ: signing.HeaderHPKEKeyBinding, modes: []Mode{ModeInstitution},
		check: checkHPKEKeyBinding},
	// A proof of possession and a continuity signature are checked against the
	// key they name, in Sign.
	signing.CtxKeyRegistrationPoP: {typ: signing.HeaderPoP, modes: []Mode{ModeInstitution}, check: checkPoP},
	signing.CtxKeyContinuity:      {typ: signing.HeaderContinuity, modes: []Mode{ModeInstitution}, check: checkContinuity},
	signing.CtxCredential:         {typ: portable.HeaderType, modes: []Mode{ModeInstitution}, check: checkCredential},
	signing.CtxStatusList:         {typ: portable.StatusListHeaderType, modes: []Mode{ModeInstitution}, check: checkStatusList},
	signing.CtxIssuanceReceipt:    {typ: portable.ReceiptHeaderType, modes: []Mode{ModeTrust}, check: checkReceipt},
	signing.CtxPresentationReceipt: {typ: portable.PresentationReceiptHeaderType, modes: []Mode{ModeTrust},
		check: checkPresentationReceipt},
	signing.CtxReleaseAuthorization: {typ: portable.ReleaseAuthorizationHeaderType, modes: []Mode{ModeTrust},
		check: checkReleaseAuthorization},
	signing.CtxReuseReceipt: {typ: portable.ReuseReceiptHeaderType, modes: []Mode{ModeTrust}, check: checkReuseReceipt},
	signing.CtxChangeReceipt: {typ: portable.ChangeReceiptHeaderType, modes: []Mode{ModeTrust},
		check: checkChangeReceipt},
	signing.CtxVerificationAttestation: {typ: portable.VerificationAttestationHeaderType, modes: []Mode{ModeInstitution},
		check: checkVerificationAttestation},
}

// checkVerificationAttestation checks an institution's verification
// attestation: it names its institution, verification and credential, binds
// a document by digest and the government key that signed it, and states a
// VERIFIED result in this agent's environment.
func checkVerificationAttestation(cfg Config, payload json.RawMessage) error {
	var p portable.VerificationAttestationPayload
	if err := strict(payload, &p); err != nil {
		return err
	}
	for field, id := range map[string]string{"attestation_id": p.AttestationID, "verification_id": p.VerificationID,
		"credential_id": p.CredentialID, "issuer_institution_id": p.IssuerInstitutionID} {
		if _, err := uuid.Parse(id); err != nil {
			return fmt.Errorf("agent: %s is not a uuid", field)
		}
	}
	if p.IssuerInstitutionID != cfg.InstitutionID {
		return errors.New("agent: an attestation speaks only for this agent's institution")
	}
	if p.Environment != cfg.Environment {
		return errors.New("agent: an attestation is for this agent's environment")
	}
	if p.Result != "VERIFIED" || !slices.Contains([]string{portable.AL1, portable.AL2, portable.AL3}, p.AssuranceLevel) || p.DocumentIssuerKeyID == "" {
		return errors.New("agent: an attestation states a VERIFIED result, an assurance level and the document's key")
	}
	for field, d := range map[string]string{"credential_digest": p.CredentialDigest, "document_digest": p.DocumentDigest} {
		if err := digest32(field, d); err != nil {
			return err
		}
	}
	return timestamp("verified_at", p.VerifiedAt)
}

// checkReleaseAuthorization checks a release authorization (Phase 2B): ids,
// claim names, a one-time key and an expiry.
func checkReleaseAuthorization(_ Config, payload json.RawMessage) error {
	var p portable.ReleaseAuthorizationPayload
	if err := strict(payload, &p); err != nil {
		return err
	}
	for field, id := range map[string]string{"authorization_id": p.AuthorizationID, "request_id": p.RequestID,
		"credential_id": p.CredentialID} {
		if _, err := uuid.Parse(id); err != nil {
			return fmt.Errorf("agent: %s is not a uuid", field)
		}
	}
	if len(p.Claims) == 0 || p.RecipientKey == "" || p.Nonce == "" {
		return errors.New("agent: a release names its claims, its recipient key and a nonce")
	}
	for field, d := range map[string]string{"credential_digest": p.CredentialDigest, "document_digest": p.DocumentDigest,
		"anchor_commitment": p.AnchorCommitment} {
		if err := digest32(field, d); err != nil {
			return err
		}
	}
	for _, c := range p.Claims {
		if !claimPattern.MatchString(c) {
			return fmt.Errorf("agent: %q is not a claim name", c)
		}
	}
	return timestamp("expires_at", p.ExpiresAt)
}

// checkReuseReceipt checks a reuse receipt (Phase 2B).
func checkReuseReceipt(_ Config, payload json.RawMessage) error {
	var p portable.ReuseReceiptPayload
	if err := strict(payload, &p); err != nil {
		return err
	}
	for field, id := range map[string]string{"request_id": p.RequestID, "audience_institution_id": p.AudienceInstitutionID,
		"issuer_institution_id": p.IssuerInstitutionID} {
		if _, err := uuid.Parse(id); err != nil {
			return fmt.Errorf("agent: %s is not a uuid", field)
		}
	}
	if !entryTypePattern.MatchString(p.PurposeCode) {
		return errors.New("agent: purpose_code is not a purpose code")
	}
	for field, d := range map[string]string{"credential_digest": p.CredentialDigest, "anchor_commitment": p.AnchorCommitment,
		"attestation_digest": p.AttestationDigest, "document_digest": p.DocumentDigest,
		"control_document_digest": p.ControlDocumentDigest, "consent_artefact_digest": p.ConsentArtefactDigest,
		"nonce_digest": p.NonceDigest, "capture_digest": p.CaptureDigest} {
		if err := digest32(field, d); err != nil {
			return err
		}
	}
	return timestamp("issued_at", p.IssuedAt)
}

// checkChangeReceipt checks uKYC's change receipt: its notice and both
// institutions are named, both credentials and every bound artefact are
// digests.
func checkChangeReceipt(_ Config, payload json.RawMessage) error {
	var p portable.ChangeReceiptPayload
	if err := strict(payload, &p); err != nil {
		return err
	}
	for field, id := range map[string]string{"notice_id": p.NoticeID, "audience_institution_id": p.AudienceInstitutionID,
		"issuer_institution_id": p.IssuerInstitutionID} {
		if _, err := uuid.Parse(id); err != nil {
			return fmt.Errorf("agent: %s is not a uuid", field)
		}
	}
	if !entryTypePattern.MatchString(p.PurposeCode) || len(p.ReleasedClaims) == 0 {
		return errors.New("agent: a change receipt names its purpose and the claims released")
	}
	for field, d := range map[string]string{"predecessor_credential_digest": p.PredecessorCredentialDigest,
		"credential_digest": p.CredentialDigest, "anchor_commitment": p.AnchorCommitment,
		"attestation_digest": p.AttestationDigest, "document_digest": p.DocumentDigest,
		"consent_artefact_digest": p.ConsentArtefactDigest, "nonce_digest": p.NonceDigest} {
		if err := digest32(field, d); err != nil {
			return err
		}
	}
	return timestamp("issued_at", p.IssuedAt)
}

// strict decodes a payload into v, refusing unknown fields.
func strict(payload json.RawMessage, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("agent: payload: %w", err)
	}
	return nil
}

var (
	registryIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	entryTypePattern  = regexp.MustCompile(`^[A-Z][A-Z_]{2,63}$`)
	claimPattern      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

func digest32(field, v string) error {
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(b) != 32 {
		return fmt.Errorf("agent: %s is not a base64url 32-byte digest", field)
	}
	return nil
}

func timestamp(field, v string) error {
	if _, err := time.Parse(time.RFC3339Nano, v); err != nil {
		return fmt.Errorf("agent: %s is not an RFC 3339 time", field)
	}
	return nil
}

// sameRegistry binds a trust agent to its deployment's trust domain: it will
// not sign another registry's entries, whoever asks.
func sameRegistry(cfg Config, id string) error {
	if !registryIDPattern.MatchString(id) {
		return errors.New("agent: registry_id is not a registry id")
	}
	if id != cfg.RegistryID {
		return fmt.Errorf("agent: this agent signs for registry %q, not %q", cfg.RegistryID, id)
	}
	return nil
}

func checkRegistryEntry(cfg Config, payload json.RawMessage) error {
	var p struct {
		RegistryID    string `json:"registry_id"`
		LogSeq        int64  `json:"log_seq"`
		PrevEntryHash string `json:"prev_entry_hash"`
		EntryType     string `json:"entry_type"`
		BodyDigest    string `json:"body_digest"`
	}
	if err := strict(payload, &p); err != nil {
		return err
	}
	if err := sameRegistry(cfg, p.RegistryID); err != nil {
		return err
	}
	if p.LogSeq < 1 {
		return errors.New("agent: log_seq starts at 1")
	}
	if !entryTypePattern.MatchString(p.EntryType) {
		return errors.New("agent: entry_type is not an entry type")
	}
	if err := digest32("prev_entry_hash", p.PrevEntryHash); err != nil {
		return err
	}
	return digest32("body_digest", p.BodyDigest)
}

func checkRegistryCheckpoint(cfg Config, payload json.RawMessage) error {
	var p struct {
		RegistryID    string `json:"registry_id"`
		CheckpointSeq int64  `json:"checkpoint_seq"`
		TreeSize      int64  `json:"tree_size"`
		HeadHash      string `json:"head_hash"`
		IssuedAt      string `json:"issued_at"`
	}
	if err := strict(payload, &p); err != nil {
		return err
	}
	if err := sameRegistry(cfg, p.RegistryID); err != nil {
		return err
	}
	if p.CheckpointSeq < 1 || p.TreeSize < 1 {
		return errors.New("agent: checkpoint_seq and tree_size start at 1")
	}
	if err := digest32("head_hash", p.HeadHash); err != nil {
		return err
	}
	return timestamp("issued_at", p.IssuedAt)
}

func checkAuditCheckpoint(_ Config, payload json.RawMessage) error {
	var p struct {
		TenantID      string `json:"tenant_id"`
		CheckpointSeq int64  `json:"checkpoint_seq"`
		LastSeq       int64  `json:"last_seq"`
		HeadHash      string `json:"head_hash"`
		IssuedAt      string `json:"issued_at"`
	}
	if err := strict(payload, &p); err != nil {
		return err
	}
	if _, err := uuid.Parse(p.TenantID); err != nil {
		return errors.New("agent: tenant_id is not a uuid")
	}
	if p.CheckpointSeq < 1 || p.LastSeq < 1 {
		return errors.New("agent: checkpoint_seq and last_seq start at 1")
	}
	if err := digest32("head_hash", p.HeadHash); err != nil {
		return err
	}
	return timestamp("issued_at", p.IssuedAt)
}

func checkInstitutionCosign(cfg Config, payload json.RawMessage) error {
	var p signing.CosignPayload
	if err := strict(payload, &p); err != nil {
		return err
	}
	if !registryIDPattern.MatchString(p.RegistryID) {
		return errors.New("agent: registry_id is not a registry id")
	}
	if p.InstitutionID != cfg.InstitutionID {
		return fmt.Errorf("agent: this agent co-signs for institution %s only", cfg.InstitutionID)
	}
	if !entryTypePattern.MatchString(p.EntryType) {
		return errors.New("agent: entry_type is not an entry type")
	}
	return digest32("body_digest", p.BodyDigest)
}

// checkHPKEKeyBinding checks the shape of an encryption key's binding.
//
// Unlike a proof of possession there is nothing here for Sign to check against
// a key this agent holds, and that is the point: the agent is asserting a key
// it does not hold and could not use, with the admin key that is allowed to say
// so. An X25519 KEM key cannot sign, so it cannot speak for itself.
func checkHPKEKeyBinding(cfg Config, payload json.RawMessage) error {
	var p signing.HPKEKeyBindingPayload
	if err := strict(payload, &p); err != nil {
		return err
	}
	switch {
	case !registryIDPattern.MatchString(p.RegistryID):
		return errors.New("agent: registry_id is not a registry id")
	case p.InstitutionID != cfg.InstitutionID:
		return fmt.Errorf("agent: this agent binds keys for institution %s only", cfg.InstitutionID)
	case !keyIDPattern.MatchString(p.KeyID):
		return errors.New("agent: key_id is not a key id")
	case p.Purpose != string(signing.PurposeHPKEEncryption):
		return fmt.Errorf("agent: this binding is for %s keys, not %q", signing.PurposeHPKEEncryption, p.Purpose)
	case p.KEM != hpke.KEMName:
		return fmt.Errorf("agent: kem %q is not %s", p.KEM, hpke.KEMName)
	case p.Environment != cfg.Environment:
		return fmt.Errorf("agent: this agent binds keys for environment %s only", cfg.Environment)
	case strings.TrimSpace(p.RegistryNonce) == "":
		return errors.New("agent: a binding names its registry nonce")
	}
	if _, err := hpke.ParsePublicKey(p.PublicKey); err != nil {
		return fmt.Errorf("agent: public_key: %w", err)
	}
	return nil
}

// checkPoP checks the shape of a proof of possession. That it names a key this
// agent holds, with that key's public half and purpose, is checked in Sign.
func checkPoP(cfg Config, payload json.RawMessage) error {
	var p signing.PoPPayload
	if err := strict(payload, &p); err != nil {
		return err
	}
	if !registryIDPattern.MatchString(p.RegistryID) {
		return errors.New("agent: registry_id is not a registry id")
	}
	if p.InstitutionID != cfg.InstitutionID {
		return fmt.Errorf("agent: this agent proves possession for institution %s only", cfg.InstitutionID)
	}
	if p.Alg != string(signing.Ed25519) {
		return errors.New("agent: a proof of possession is for an Ed25519 key")
	}
	switch p.Environment {
	case "dev", "test", "prod":
	default:
		return errors.New("agent: environment is dev, test or prod")
	}
	if n, err := base64.RawURLEncoding.DecodeString(p.RegistryNonce); err != nil || len(n) < 16 {
		return errors.New("agent: registry_nonce is not a base64url nonce of at least 128 bits")
	}
	return nil
}

var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// checkContinuity checks the shape of a continuity signature: a key of this
// institution vouching for a different key of a purpose that rotates. That it
// names a key this agent holds, as the predecessor, is checked in Sign.
func checkContinuity(cfg Config, payload json.RawMessage) error {
	var p signing.ContinuityPayload
	if err := strict(payload, &p); err != nil {
		return err
	}
	if !registryIDPattern.MatchString(p.RegistryID) {
		return errors.New("agent: registry_id is not a registry id")
	}
	if p.InstitutionID != cfg.InstitutionID {
		return fmt.Errorf("agent: this agent vouches for keys of institution %s only", cfg.InstitutionID)
	}
	switch signing.Purpose(p.Purpose) {
	case signing.PurposeCredentialSigning, signing.PurposeStatusSigning:
	default:
		return fmt.Errorf("agent: %q keys are not rotated with a continuity signature", p.Purpose)
	}
	if !keyIDPattern.MatchString(p.SuccessorKeyID) || p.SuccessorKeyID == p.PredecessorKeyID {
		return errors.New("agent: successor_key_id is not another key id")
	}
	return digest32("record_digest", p.RecordDigest)
}

// checkCredential checks a PortableCredential payload (04 §14.2): the v1
// schema exactly, in this agent's environment, with well-formed times,
// levels, commitments and status reference. The agent cannot know whether the
// claims are true — the issuance job does — but it will not sign anything that
// is not a credential of this shape.
func checkCredential(cfg Config, payload json.RawMessage) error {
	p, err := portable.ParsePayload(payload)
	if err != nil {
		return err
	}
	if p.Environment != cfg.Environment {
		return fmt.Errorf("agent: a %s credential, and this agent signs in %s", p.Environment, cfg.Environment)
	}
	if strings.TrimSpace(p.CredentialID) == "" || strings.TrimSpace(p.CredentialLineageID) == "" {
		return errors.New("agent: a credential names itself and its lineage")
	}
	switch p.EvidenceBasis {
	case portable.BasisDirect, portable.BasisReliance:
	default:
		return fmt.Errorf("agent: evidence_basis %q", p.EvidenceBasis)
	}
	if err := timestamp("issued_at", p.IssuedAt); err != nil {
		return err
	}
	from, err1 := time.Parse(time.RFC3339Nano, p.ValidFrom)
	until, err2 := time.Parse(time.RFC3339Nano, p.ValidUntil)
	if err1 != nil || err2 != nil || !until.After(from) {
		return errors.New("agent: valid_from and valid_until are RFC 3339 times, the second later")
	}
	level := func(l string) bool { return l == portable.AL1 || l == portable.AL2 || l == portable.AL3 }
	if !level(p.Assurance.OverallLevel) || len(p.Assurance.Claims) == 0 {
		return errors.New("agent: a credential has an assurance level and at least one claim")
	}
	seen := map[string]bool{}
	for _, c := range p.Assurance.Claims {
		if c.Name == "" || seen[c.Name] || !level(c.Level) || len(c.Methods) == 0 {
			return fmt.Errorf("agent: claim %q is malformed or repeated", c.Name)
		}
		seen[c.Name] = true
		if err := digest32("claim commitment", c.Commitment); err != nil {
			return err
		}
		if err := timestamp("verified_at", c.VerifiedAt); err != nil {
			return err
		}
	}
	for _, list := range [][]string{p.DocumentCommitments, p.EvidenceCommitments} {
		for _, c := range list {
			if err := digest32("commitment", c); err != nil {
				return err
			}
		}
	}
	if !portable.KnownSchema(p) {
		return fmt.Errorf("agent: credential schema %q version %q", p.Schema, p.Provenance.CredentialSchemaVersion)
	}
	if p.AnchorCommitment != "" {
		if err := digest32("anchor commitment", p.AnchorCommitment); err != nil {
			return err
		}
	}
	if !keyIDPattern.MatchString(p.Status.ListID) || p.Status.Index < 0 {
		return errors.New("agent: the status reference is malformed")
	}
	return nil
}

// checkStatusList checks a status list: a 2-bit list of at least the herd
// size, whose compressed bits hold exactly what its size says.
func checkStatusList(_ Config, payload json.RawMessage) error {
	var p portable.StatusListPayload
	if err := strict(payload, &p); err != nil {
		return err
	}
	if !keyIDPattern.MatchString(p.ListID) || p.ListVersion < 1 {
		return errors.New("agent: a status list names itself and its version")
	}
	if _, err := portable.DecodeBits(p); err != nil {
		return err
	}
	published, err1 := time.Parse(time.RFC3339Nano, p.PublishedAt)
	next, err2 := time.Parse(time.RFC3339Nano, p.NextPublicationBy)
	if err1 != nil || err2 != nil || !next.After(published) {
		return errors.New("agent: published_at and next_publication_by are RFC 3339 times, the second later")
	}
	return nil
}

// checkReceipt checks an issuance receipt: for this agent's registry, naming a
// log position, a digest, an issuer and a key.
// checkPresentationReceipt reads a presentation receipt before signing it: an
// agent that signed whatever it was handed under this context could be made to
// state that any credential was presented to anyone.
func checkPresentationReceipt(_ Config, payload json.RawMessage) error {
	var p portable.PresentationReceiptPayload
	if err := strict(payload, &p); err != nil {
		return err
	}
	for field, id := range map[string]string{
		"presentation_id": p.PresentationID, "audience_institution_id": p.AudienceInstitutionID,
		"consent_id": p.ConsentID, "holder_verification.capture_id": p.HolderVerification.CaptureID,
	} {
		if _, err := uuid.Parse(id); err != nil {
			return fmt.Errorf("agent: %s is not a uuid", field)
		}
	}
	if !entryTypePattern.MatchString(p.PurposeCode) {
		return errors.New("agent: purpose_code is not a purpose code")
	}
	if p.HolderVerification.Result != "PASS" {
		// A receipt exists only for a presentation that passed. There is
		// nothing to be signed about one that did not.
		return errors.New("agent: a presentation receipt states a PASS")
	}
	for field, digest := range map[string]string{
		"rp_nonce_digest": p.RPNonceDigest, "credential_digest": p.CredentialDigest,
		"holder_verification.liveness_evidence_digest": p.HolderVerification.LivenessEvidenceDigest,
		"holder_verification.match_evidence_digest":    p.HolderVerification.MatchEvidenceDigest,
	} {
		if err := digest32(field, digest); err != nil {
			return err
		}
	}
	for _, claim := range p.DisclosedClaims {
		if !claimPattern.MatchString(claim) {
			return errors.New("agent: disclosed_claims are claim names")
		}
	}
	return timestamp("authorized_at", p.AuthorizedAt)
}

func checkReceipt(cfg Config, payload json.RawMessage) error {
	var p portable.ReceiptPayload
	if err := strict(payload, &p); err != nil {
		return err
	}
	if err := sameRegistry(cfg, p.RegistryID); err != nil {
		return err
	}
	if p.LogSeq < 1 {
		return errors.New("agent: log_seq starts at 1")
	}
	if _, err := uuid.Parse(p.IssuerInstitutionID); err != nil {
		return errors.New("agent: issuer_institution_id is not a uuid")
	}
	if !keyIDPattern.MatchString(p.KeyID) {
		return errors.New("agent: key_id is not a key id")
	}
	if err := digest32("credential_digest", p.CredentialDigest); err != nil {
		return err
	}
	return timestamp("logged_at", p.LoggedAt)
}
