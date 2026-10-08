package trust

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Government document-issuer keys in the registry (Phase 2B step 1, ADR-027).
//
// A relier that is to check a government signature itself has to learn the
// government's key from somewhere it can verify, not from us. The registry has
// carried DOCUMENT_ISSUER_KEY_CHANGED as an entry type since Phase 1B; nothing
// wrote it. Now governance does, and the DOCUMENT_ISSUER trust list the intake
// verifier reads is the projection of those entries, written in the same unit.

// Document-issuer key states.
const (
	DocumentIssuerKeyActive  = "ACTIVE"
	DocumentIssuerKeyRevoked = "REVOKED"
)

// Reasons a document-issuer key change is refused.
const (
	ReasonDocumentIssuerKeyExists  = "DOCUMENT_ISSUER_KEY_EXISTS"
	ReasonDocumentIssuerKeyUnknown = "DOCUMENT_ISSUER_KEY_UNKNOWN"
)

// DocumentIssuerKeyChangedBody is the registry entry: a government key added
// to the trust list, or withdrawn from it.
type DocumentIssuerKeyChangedBody struct {
	DocumentIssuerID string `json:"document_issuer_id"`
	KeyID            string `json:"key_id"`
	Alg              string `json:"alg"`
	PublicKey        string `json:"public_key"`
	State            string `json:"state"`
	Environment      string `json:"environment"`
	ReasonCode       string `json:"reason_code"`
	DecidedBy        string `json:"decided_by"`
}

func (b DocumentIssuerKeyChangedBody) validate() error {
	switch {
	case strings.TrimSpace(b.DocumentIssuerID) == "" || !keyIDPattern.MatchString(b.KeyID):
		return errors.New("a document-issuer key names its issuer and a key id")
	case b.Alg != "Ed25519":
		return fmt.Errorf("document-issuer key algorithm %q", b.Alg)
	case b.State != DocumentIssuerKeyActive && b.State != DocumentIssuerKeyRevoked:
		return fmt.Errorf("document-issuer key state %q", b.State)
	case b.Environment != "dev" && b.Environment != "test" && b.Environment != "prod":
		return fmt.Errorf("document-issuer key environment %q", b.Environment)
	case !reasonPattern.MatchString(b.ReasonCode):
		return errors.New("a document-issuer key change carries a reason code")
	}
	pub, err := base64.RawURLEncoding.DecodeString(b.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("a document-issuer key's public key is not Ed25519")
	}
	return nil
}

// DocumentIssuerKeyRequest is governance adding or withdrawing a government key.
type DocumentIssuerKeyRequest struct {
	DocumentIssuerID string
	KeyID            string
	PublicKey        ed25519.PublicKey
	Environment      string
	// State is ACTIVE to add the key, REVOKED to withdraw it.
	State      string
	ReasonCode string
	Principal  string
	CommandID  string
}

// SetDocumentIssuerKey records a government key's addition or withdrawal in
// the registry and in the trust list, in one unit. Adding a key that is already
// present with the same public key, or withdrawing one already withdrawn, is
// the same answer rather than a second entry.
func (g *Governance) SetDocumentIssuerKey(ctx context.Context, req DocumentIssuerKeyRequest) (int64, error) {
	if strings.TrimSpace(req.Principal) == "" || req.CommandID == "" {
		return 0, errors.New("trust: a governance decision names its principal and command")
	}
	body := DocumentIssuerKeyChangedBody{
		DocumentIssuerID: req.DocumentIssuerID, KeyID: req.KeyID, Alg: "Ed25519",
		PublicKey: base64.RawURLEncoding.EncodeToString(req.PublicKey), State: req.State,
		Environment: req.Environment, ReasonCode: req.ReasonCode, DecidedBy: req.Principal,
	}
	if err := body.validate(); err != nil {
		return 0, fsm.PreconditionFailed(ReasonInvalidReasonCode, "%v", err)
	}
	var seq int64
	err := g.log.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx); err != nil {
			return err
		}
		// Under the head lock, so no other unit changes the list between the
		// check and the entry.
		if err := g.log.lockHead(ctx, u); err != nil {
			return err
		}
		tx := u.Tx()
		var (
			state  string
			public []byte
		)
		err := tx.QueryRow(ctx, `SELECT state, public_key FROM document_issuer_keys WHERE key_id = $1`, req.KeyID).
			Scan(&state, &public)
		exists := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("trust: read the document-issuer key: %w", err)
		}
		switch req.State {
		case DocumentIssuerKeyActive:
			if exists {
				if state == DocumentIssuerKeyActive && ed25519.PublicKey(public).Equal(req.PublicKey) {
					return nil
				}
				return fsm.ConflictBecause(ReasonDocumentIssuerKeyExists, "document-issuer key %s is already in the trust list", req.KeyID)
			}
		case DocumentIssuerKeyRevoked:
			if !exists {
				return fsm.PreconditionFailed(ReasonDocumentIssuerKeyUnknown, "document-issuer key %s is not in the trust list", req.KeyID)
			}
			if state == DocumentIssuerKeyRevoked {
				return nil
			}
			if !ed25519.PublicKey(public).Equal(req.PublicKey) {
				return fsm.PreconditionFailed(ReasonDocumentIssuerKeyUnknown, "document-issuer key %s has another public key", req.KeyID)
			}
		}
		e, err := g.log.AppendIn(ctx, u, EntryDocumentIssuerKeyChanged, body)
		if err != nil {
			return err
		}
		seq = e.LogSeq
		if req.State == DocumentIssuerKeyActive {
			_, err = tx.Exec(ctx, `
				INSERT INTO document_issuer_keys (key_id, document_issuer_id, algorithm, public_key, state, environment,
					registered_log_seq)
				VALUES ($1, $2, 'Ed25519', $3, 'ACTIVE', $4, $5)`,
				req.KeyID, req.DocumentIssuerID, []byte(req.PublicKey), req.Environment, e.LogSeq)
		} else {
			_, err = tx.Exec(ctx, `
				UPDATE document_issuer_keys SET state = 'REVOKED', revoked_at = now(), revoked_log_seq = $2
				 WHERE key_id = $1`, req.KeyID, e.LogSeq)
		}
		if err != nil {
			return fmt.Errorf("trust: project the document-issuer key: %w", err)
		}
		return applier.AuditIn(ctx, u, applier.AuditEntry{
			TenantID: g.log.tenantID, AuditType: "DOCUMENT_ISSUER_KEY_CHANGED", Actor: governance(req.Principal),
			TargetType: "document_issuer_key", TargetID: req.KeyID, Outcome: audit.OutcomeSuccess,
			Payload: map[string]any{"document_issuer_id": req.DocumentIssuerID, "state": req.State,
				"environment": req.Environment, "log_seq": e.LogSeq, "reason_code": req.ReasonCode},
		})
	})
	return seq, err
}

// documentIssuerKey is one government key as the log defines it.
type documentIssuerKey struct {
	body                  DocumentIssuerKeyChangedBody
	fromSeq, revokedAtSeq int64
}

// projectDocumentIssuerKey applies one entry. The log's rules: a key id is
// added once, never with a public key another key already holds, and withdrawn
// only while active and only under the public key it was added with.
func projectDocumentIssuerKey(e Entry, keys map[string]documentIssuerKey, held keyMaterial) error {
	var b DocumentIssuerKeyChangedBody
	if err := json.Unmarshal(e.Body, &b); err != nil {
		return fmt.Errorf("entry %d: %w", e.LogSeq, err)
	}
	if err := b.validate(); err != nil {
		return fmt.Errorf("entry %d: %w", e.LogSeq, err)
	}
	current, exists := keys[b.KeyID]
	switch b.State {
	case DocumentIssuerKeyActive:
		if exists {
			return fmt.Errorf("entry %d: document-issuer key %s is added twice", e.LogSeq, b.KeyID)
		}
		if err := held.claim(e.LogSeq, b.KeyID, b.PublicKey); err != nil {
			return err
		}
		keys[b.KeyID] = documentIssuerKey{body: b, fromSeq: e.LogSeq}
	case DocumentIssuerKeyRevoked:
		if !exists || current.revokedAtSeq != 0 || current.body.PublicKey != b.PublicKey {
			return fmt.Errorf("entry %d: document-issuer key %s is withdrawn without being active", e.LogSeq, b.KeyID)
		}
		current.revokedAtSeq = e.LogSeq
		keys[b.KeyID] = current
	}
	return nil
}
