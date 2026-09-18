package agent

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/signing"
)

// A context the agent has no schema for is refused. That is what keeps the
// agent from being a signing oracle: it signs only artefacts it can read, and
// only fields of the right shape (§20.3). The credential and status-list
// schemas arrive with issuance (P1.7); until then those contexts fail closed.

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
	// A proof of possession and a continuity signature are checked against the
	// key they name, in Sign.
	signing.CtxKeyRegistrationPoP: {typ: signing.HeaderPoP, modes: []Mode{ModeInstitution}, check: checkPoP},
	signing.CtxKeyContinuity:      {typ: signing.HeaderContinuity, modes: []Mode{ModeInstitution}, check: checkContinuity},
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
