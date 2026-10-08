package trust

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/institution"
	"ukyc/services/api-gateway/internal/domain/signingkey"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
)

// Issuance receipts (§21.2 CREDENTIAL_LOGGED; 04 §14.5 step 5). The registry
// logs a credential's digest only after checking the issuer's signature
// against the issuer's ACTIVE credential_signing key, so the log records only
// validly signed credentials; and it returns a receipt, signed by the trust_log
// key, saying "this digest was logged at this position". A relying party
// needs the receipt (V7), and judges the issuer's key by that position (V8,
// V9) — so a stolen key cannot backdate a signature past its revocation.

// CredentialLoggedBody is a CREDENTIAL_LOGGED entry: a digest, and who signed
// it with which key. No subject data, no claims, no commitments.
type CredentialLoggedBody struct {
	CredentialDigest        string `json:"credential_digest"`
	IssuerInstitutionID     string `json:"issuer_institution_id"`
	KeyID                   string `json:"key_id"`
	CredentialSchemaVersion string `json:"credential_schema_version"`
}

// Reason codes for a credential the registry will not log.
const (
	ReasonCredentialMalformed = "CREDENTIAL_MALFORMED"
	ReasonIssuerNotTrusted    = "ISSUER_NOT_TRUSTED"
	ReasonKeyUnknown          = "KEY_UNKNOWN"
	ReasonKeyWrongPurpose     = "KEY_WRONG_PURPOSE"
	ReasonKeyNotActive        = "KEY_NOT_ACTIVE"
	ReasonKeyEnvMismatch      = "KEY_ENV_MISMATCH"
	ReasonSignatureInvalid    = "SIGNATURE_INVALID"
)

// Receipt is a signed issuance receipt.
type Receipt struct {
	Payload     portable.ReceiptPayload
	SignedBytes []byte
	Signature   []byte
	KeyID       string
}

// Signed is the receipt as a credential envelope carries it.
func (r Receipt) Signed() portable.Signed {
	return portable.Signed{Signed: json.RawMessage(r.SignedBytes), Sig: base64.RawURLEncoding.EncodeToString(r.Signature)}
}

// Receipts logs issued credentials. It signs receipts with the trust_log key,
// which is never the key that signs registry entries.
type Receipts struct {
	log    *Log
	signer Signer
}

// NewReceipts builds the receipting side of a registry.
func NewReceipts(log *Log, trustLog Signer) (*Receipts, error) {
	switch {
	case log == nil || trustLog == nil:
		return nil, errors.New("trust: receipts need the registry log and a trust_log signer")
	case trustLog.Purpose() != signing.PurposeTrustLog:
		return nil, fmt.Errorf("trust: receipts are signed by a trust_log key, not %s", trustLog.Purpose())
	}
	return &Receipts{log: log, signer: trustLog}, nil
}

// credentialUnderReceipt is what the registry reads from a credential before
// logging it: the header, and the payload's environment and schema version.
type credentialUnderReceipt struct {
	hdr         signing.Header
	issuer      uuid.UUID
	environment string
	schema      string
}

func readCredential(signed []byte) (credentialUnderReceipt, error) {
	if canonical, err := canonjson.Canonicalize(signed); err != nil || !bytes.Equal(canonical, signed) {
		return credentialUnderReceipt{}, fsm.PreconditionFailed(ReasonCredentialMalformed, "the signing object is not in canonical form")
	}
	var obj signing.Object
	if err := portable.Strict(signed, &obj); err != nil {
		return credentialUnderReceipt{}, fsm.PreconditionFailed(ReasonCredentialMalformed, "the signing object does not parse: %v", err)
	}
	if obj.Ctx != signing.CtxCredential || obj.Hdr.Typ != portable.HeaderType {
		return credentialUnderReceipt{}, fsm.PreconditionFailed(ReasonCredentialMalformed, "%q/%q is not a PortableCredential", obj.Ctx, obj.Hdr.Typ)
	}
	issuer, err := uuid.Parse(obj.Hdr.IssuerInstitutionID)
	if err != nil {
		return credentialUnderReceipt{}, fsm.PreconditionFailed(ReasonCredentialMalformed, "the issuer is not an institution id")
	}
	p, err := portable.ParsePayload(obj.Payload)
	if err != nil {
		return credentialUnderReceipt{}, fsm.PreconditionFailed(ReasonCredentialMalformed, "%v", err)
	}
	if !portable.KnownSchema(p) {
		return credentialUnderReceipt{}, fsm.PreconditionFailed(ReasonCredentialMalformed, "credential schema version %q", p.Provenance.CredentialSchemaVersion)
	}
	return credentialUnderReceipt{hdr: obj.Hdr, issuer: issuer, environment: p.Environment, schema: p.Provenance.CredentialSchemaVersion}, nil
}

// LogCredential logs a signed credential and returns its receipt.
//
// Under the registry head lock, so the key's state cannot change underneath:
// the key must be the issuer's credential_signing key, the signature must
// verify under it, and — for a credential not yet logged — the key must be
// ACTIVE, in the credential's environment and within its validity, and the
// issuer ACTIVE with the capability to issue. The same credential logged again
// gets the receipt it got the first time, whatever has happened to the key
// since: its position is already fixed.
func (r *Receipts) LogCredential(ctx context.Context, signed, sig []byte) (Receipt, error) {
	c, err := readCredential(signed)
	if err != nil {
		return Receipt{}, err
	}
	sum := sha256.Sum256(signed)
	var out Receipt
	err = r.log.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx); err != nil {
			return err
		}
		if err := r.log.lockHead(ctx, u); err != nil {
			return err
		}
		tx := u.Tx()
		k, err := LoadKey(ctx, tx, r.log.registryID, c.hdr.KeyID)
		if fsm.IsCode(err, fsm.CodeNotFound) {
			return fsm.PreconditionFailed(ReasonKeyUnknown, "key %s is not in the registry", c.hdr.KeyID)
		}
		if err != nil {
			return err
		}
		if k.InstitutionID != c.issuer || k.Purpose != signing.PurposeCredentialSigning {
			return fsm.PreconditionFailed(ReasonKeyWrongPurpose, "key %s is not %s's credential_signing key", k.KeyID, c.issuer)
		}
		pub, err := k.Signing()
		if err != nil {
			return fsm.PreconditionFailed(ReasonKeyWrongPurpose, "%v", err)
		}
		if _, err := signing.Verify(signing.Key{KeyID: k.KeyID, Purpose: k.Purpose, Algorithm: signing.Ed25519, Public: pub},
			signing.CtxCredential, signed, sig); err != nil {
			return fsm.PreconditionFailed(ReasonSignatureInvalid, "the credential's signature does not verify under %s: %v", k.KeyID, err)
		}

		if prior, found, err := receiptFor(ctx, tx, r.log.registryID, sum[:]); err != nil || found {
			out = prior
			return err
		}

		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
			return fmt.Errorf("trust: read the database clock: %w", err)
		}
		switch {
		case k.State != signingkey.StateActive:
			return fsm.PreconditionFailed(ReasonKeyNotActive, "key %s is %s", k.KeyID, k.State)
		case !now.Before(k.ValidUntil):
			return fsm.PreconditionFailed(ReasonKeyNotActive, "key %s was valid until %s", k.KeyID, k.ValidUntil.Format(time.RFC3339))
		case k.Environment != c.environment:
			return fsm.PreconditionFailed(ReasonKeyEnvMismatch, "a %s credential signed by a %s key", c.environment, k.Environment)
		}
		v, registry, err := LoadInstitution(ctx, tx, c.issuer)
		if err != nil && !fsm.IsCode(err, fsm.CodeNotFound) {
			return err
		}
		if err != nil || registry != r.log.registryID || v.State != institution.StateActive || !v.CanIssue {
			return fsm.PreconditionFailed(ReasonIssuerNotTrusted, "institution %s may not issue in registry %s", c.issuer, r.log.registryID)
		}

		e, err := r.log.AppendIn(ctx, u, EntryCredentialLogged, CredentialLoggedBody{
			CredentialDigest: b64(sum[:]), IssuerInstitutionID: c.issuer.String(), KeyID: k.KeyID, CredentialSchemaVersion: c.schema,
		})
		if err != nil {
			return err
		}
		if err := r.log.requireCertifiedKey(ctx, tx, r.signer, signing.PurposeTrustLog, e.LogSeq, nil); err != nil {
			return err
		}
		payload := portable.ReceiptPayload{
			RegistryID: r.log.registryID, LogSeq: e.LogSeq, CredentialDigest: b64(sum[:]),
			IssuerInstitutionID: c.issuer.String(), KeyID: k.KeyID, LoggedAt: e.AppendedAt.UTC().Format(time.RFC3339Nano),
		}
		s, err := signBounded(ctx, r.signer, signing.CtxIssuanceReceipt, portable.ReceiptHeaderType, payload)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO registry_receipts (registry_id, log_seq, credential_digest, signed_bytes, signature, signer_key_id)
			VALUES ($1,$2,$3,$4,$5,$6)`, r.log.registryID, e.LogSeq, sum[:], s.SignedBytes, s.Bytes, s.KeyID); err != nil {
			return fmt.Errorf("trust: record receipt %d: %w", e.LogSeq, err)
		}
		out = Receipt{Payload: payload, SignedBytes: s.SignedBytes, Signature: s.Bytes, KeyID: s.KeyID}
		return nil
	})
	return out, err
}

// StoredReceipt is a receipt as the registry keeps it.
type StoredReceipt struct {
	LogSeq           int64
	CredentialDigest []byte
	SignedBytes      []byte
	Signature        []byte
	SignerKeyID      string
}

// credentialLogged checks a CREDENTIAL_LOGGED entry against the log before it:
// a digest logged once, for an ACTIVE institution that may issue, under its
// ACTIVE credential_signing key. The issuer's signature is not in the log —
// the credential never is — so that the registry checked it before appending
// is the one thing a replay cannot re-check.
func (p *Projection) credentialLogged(e Entry, logged map[string]bool) error {
	var b CredentialLoggedBody
	if err := strictBody(e, &b); err != nil {
		return err
	}
	if d, err := base64.RawURLEncoding.DecodeString(b.CredentialDigest); err != nil || len(d) != sha256.Size {
		return fmt.Errorf("entry %d: credential_digest is not a SHA-256 digest", e.LogSeq)
	}
	if logged[b.CredentialDigest] {
		return fmt.Errorf("entry %d: credential %s is logged twice", e.LogSeq, b.CredentialDigest)
	}
	logged[b.CredentialDigest] = true
	id, err := uuid.Parse(b.IssuerInstitutionID)
	v, ok := p.Institutions[id]
	if err != nil || !ok || v.State != institution.StateActive || !v.CanIssue {
		return fmt.Errorf("entry %d: institution %s may not issue at this position", e.LogSeq, b.IssuerInstitutionID)
	}
	k, ok := p.Keys[b.KeyID]
	if !ok || k.InstitutionID != id || k.Purpose != signing.PurposeCredentialSigning || k.State != signingkey.StateActive {
		return fmt.Errorf("entry %d: %s is not institution %s's ACTIVE credential_signing key here", e.LogSeq, b.KeyID, id)
	}
	// Both versions the log has ever logged: a v1 entry written before
	// ADR-027 is history, and must keep projecting.
	if b.CredentialSchemaVersion != portable.SchemaVersion && b.CredentialSchemaVersion != portable.SchemaVersionV1 {
		return fmt.Errorf("entry %d: credential schema version %q", e.LogSeq, b.CredentialSchemaVersion)
	}
	return nil
}

// receiptFor is the receipt already given for a digest, if any.
func receiptFor(ctx context.Context, db DB, registryID string, digest []byte) (Receipt, bool, error) {
	var s StoredReceipt
	err := db.QueryRow(ctx, `
		SELECT log_seq, credential_digest, signed_bytes, signature, signer_key_id
		  FROM registry_receipts WHERE registry_id = $1 AND credential_digest = $2`, registryID, digest).Scan(
		&s.LogSeq, &s.CredentialDigest, &s.SignedBytes, &s.Signature, &s.SignerKeyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, false, nil
	}
	if err != nil {
		return Receipt{}, false, fmt.Errorf("trust: read receipt: %w", err)
	}
	r, err := s.Receipt()
	return r, err == nil, err
}

// Receipt reads a stored receipt's payload back from the bytes that were
// signed.
func (s StoredReceipt) Receipt() (Receipt, error) {
	var obj signing.Object
	if err := json.Unmarshal(s.SignedBytes, &obj); err != nil {
		return Receipt{}, fmt.Errorf("trust: receipt %d: %w", s.LogSeq, err)
	}
	var p portable.ReceiptPayload
	if err := portable.Strict(obj.Payload, &p); err != nil {
		return Receipt{}, fmt.Errorf("trust: receipt %d: %w", s.LogSeq, err)
	}
	return Receipt{Payload: p, SignedBytes: s.SignedBytes, Signature: s.Signature, KeyID: s.SignerKeyID}, nil
}

// StoredReceipts reads every receipt a registry has given, in log order — for
// reconciling the trust agent's signing log.
func StoredReceipts(ctx context.Context, db DB, registryID string) ([]StoredReceipt, error) {
	rows, err := db.Query(ctx, `
		SELECT log_seq, credential_digest, signed_bytes, signature, signer_key_id
		  FROM registry_receipts WHERE registry_id = $1 ORDER BY log_seq`, registryID)
	if err != nil {
		return nil, fmt.Errorf("trust: read receipts: %w", err)
	}
	defer rows.Close()
	var out []StoredReceipt
	for rows.Next() {
		var s StoredReceipt
		if err := rows.Scan(&s.LogSeq, &s.CredentialDigest, &s.SignedBytes, &s.Signature, &s.SignerKeyID); err != nil {
			return nil, fmt.Errorf("trust: read receipts: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
