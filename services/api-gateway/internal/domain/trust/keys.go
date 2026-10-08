package trust

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/cloudflare/circl/kem"

	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/institution"
	"ukyc/services/api-gateway/internal/domain/signingkey"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Institution signing keys (§21.4, §26.1, §30.2). Every lifecycle step is a
// registry entry carrying the signatures that justify it, so any participant
// can re-check from the log alone that Bank A's admin key approved each of
// Bank A's keys, and that a rotated key vouched for its successor.

// registrablePurposes are the keys an institution registers through
// KEY_REGISTERED. Its first institution_admin key arrives with the institution
// itself; each later one replaces the current one through the same lifecycle,
// co-signed by it (§26.2). hpke_encryption is reserved for Phase 2.
var registrablePurposes = map[signing.Purpose]bool{
	signing.PurposeCredentialSigning: true,
	signing.PurposeStatusSigning:     true,
	signing.PurposeInstitutionAdmin:  true,
	signing.PurposeHPKEEncryption:    true,
}

// AlgX25519 is the algorithm of an encryption key. It names a KEM, not a
// signature scheme, which is why it appears only against hpke_encryption.
const AlgX25519 = "X25519"

// isEncryption reports whether a purpose names the key that receives sealed
// deliveries rather than one that signs.
func isEncryption(purpose string) bool {
	return signing.Purpose(purpose) == signing.PurposeHPKEEncryption
}

// DefaultEmergencyRotationDelay is how many registry positions a key registered
// on the emergency path — replacing a key that worked, without that key's
// continuity signature — waits before activation (§21.4 step 5).
//
// Phase 1 modelled it at zero, which meant the control existed and did nothing.
// Non-zero is what makes it a control: the registration is committed, published
// and verifiable by anyone reading the log *before* the key it replaces stops
// being the one in use. Governance still has to approve the activation; the
// delay is what stops approval and effect being the same instant.
//
// It matters more since P2.2 than when it was written. An encryption key cannot
// vouch for its successor — vouching is signing, and a KEM key does not sign —
// so every encryption-key rotation takes the emergency path. Without a delay, a
// stolen admin key could redirect every future delivery the moment it was used.
const DefaultEmergencyRotationDelay int64 = 3

var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ValidKeyID reports whether id can name an institution key. Key ids appear in
// URLs, so they are path-safe.
func ValidKeyID(id string) bool { return keyIDPattern.MatchString(id) }

// MaxKeyLifetime bounds a key's declared validity: twelve months of signing
// (§26.3), with a day's slack for a leap year.
const MaxKeyLifetime = 366 * 24 * time.Hour

// DefaultRetireGrace is how long a RETIRING key waits before the sweep retires
// it (§30.2).
const DefaultRetireGrace = 24 * time.Hour

// Revocation reasons (§21.2 signing key record).
const (
	RevocationSuperseded         = "SUPERSEDED"
	RevocationCompromised        = "COMPROMISED"
	RevocationInstitutionRevoked = "INSTITUTION_REVOKED"
	RevocationAdministrative     = "ADMINISTRATIVE"
)

// Who started a revocation.
const (
	InitiatedByInstitution = "INSTITUTION"
	InitiatedByGovernance  = "GOVERNANCE"
)

// Reason codes for key refusals.
const (
	ReasonKeyRecordInvalid     = "KEY_RECORD_INVALID"
	ReasonCosignInvalid        = "INSTITUTION_COSIGNATURE_INVALID"
	ReasonContinuityInvalid    = "CONTINUITY_SIGNATURE_INVALID"
	ReasonContinuityRequired   = "CONTINUITY_SIGNATURE_REQUIRED"
	ReasonKeyTaken             = "KEY_ALREADY_REGISTERED"
	ReasonSuccessionMismatch   = "KEY_SUCCESSION_MISMATCH"
	ReasonInstitutionNotActive = "INSTITUTION_NOT_ACTIVE"
	ReasonRevocationInvalid    = "REVOCATION_REASON_INVALID"
	ReasonCompromisePosition   = "COMPROMISE_POSITION_INVALID"
	ReasonKeyIsCurrentAdmin    = "KEY_IS_CURRENT_ADMIN"
	ReasonRotationDelay        = "ROTATION_DELAY_NOT_ELAPSED"
	// ReasonKeyApproved is an activation's default reason.
	ReasonKeyApproved = "KEY_APPROVED"
)

// KeyRecord is what an institution asks the registry to record about a new
// key. Its admin key co-signs this record's digest and, on a rotation, so does
// the key it replaces. It names a single-use registry nonce, so neither
// signature can be replayed into a second registration.
type KeyRecord struct {
	RegistryID    string `json:"registry_id"`
	InstitutionID string `json:"institution_id"`
	KeyID         string `json:"key_id"`
	Purpose       string `json:"purpose"`
	Alg           string `json:"alg"`
	PublicKey     string `json:"public_key"`
	Environment   string `json:"environment"`
	// PreviousKeyID is the key this one replaces, or "".
	PreviousKeyID string `json:"previous_key_id"`
	// ValidUntil is the institution's declared end of signing (RFC 3339).
	// Informational: verification uses log positions.
	ValidUntil    string `json:"valid_until"`
	RegistryNonce string `json:"registry_nonce"`
}

// Digest is what the co-signature and the continuity signature cover.
func (r KeyRecord) Digest() ([]byte, error) {
	_, d, err := canonicalBody(r)
	return d, err
}

// check validates a record's shape, whoever is reading it.
func (r KeyRecord) check(registryID string) (RegisteredKey, error) {
	pub, err := base64.RawURLEncoding.DecodeString(r.PublicKey)
	switch {
	case r.RegistryID != registryID:
		return nil, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "the record is for registry %q, not %q", r.RegistryID, registryID)
	case !ValidKeyID(r.KeyID):
		return nil, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "key_id is not a path-safe key id")
	case r.PreviousKeyID != "" && (!ValidKeyID(r.PreviousKeyID) || r.PreviousKeyID == r.KeyID):
		return nil, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "previous_key_id is not another key id")
	case !registrablePurposes[signing.Purpose(r.Purpose)]:
		return nil, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "purpose %q is not registered through KEY_REGISTERED", r.Purpose)
	// X25519 if and only if hpke_encryption, as the database says: neither a
	// signing key with a KEM algorithm nor an encryption key claiming Ed25519.
	case isEncryption(r.Purpose) != (r.Alg == AlgX25519):
		return nil, fsm.PreconditionFailed(ReasonKeyRecordInvalid,
			"alg is %s for an hpke_encryption key and Ed25519 for every other", AlgX25519)
	case !isEncryption(r.Purpose) && r.Alg != string(signing.Ed25519):
		return nil, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "alg is Ed25519")
	case err != nil || len(pub) != ed25519.PublicKeySize:
		// Both key kinds are 32 bytes; which kind it is was settled above.
		return nil, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "public_key is not a 32-byte base64url public key")
	case !isEncryption(r.Purpose) && signing.CheckPublicKey(pub) != nil:
		return nil, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "public_key: %v", signing.CheckPublicKey(pub))
	case strings.TrimSpace(r.RegistryNonce) == "":
		return nil, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "a record names its registry nonce")
	}
	if _, err := uuid.Parse(r.InstitutionID); err != nil {
		return nil, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "institution_id is not a uuid")
	}
	if _, err := time.Parse(time.RFC3339, r.ValidUntil); err != nil {
		return nil, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "valid_until is not an RFC 3339 time")
	}
	if isEncryption(r.Purpose) {
		if _, err := hpke.ParsePublicKeyBytes(pub); err != nil {
			return nil, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "public_key: %v", err)
		}
	}
	return RegisteredKey(pub), nil
}

// Binding is the signing object an institution's admin key signs to assert an
// encryption key as its own. It takes the proof of possession's place: a KEM
// key makes no signatures, so there is nothing it could sign to show it is
// held, and the admin key says so instead (P2.2, §20.2).
func (r KeyRecord) Binding(adminKeyID string) ([]byte, error) {
	return signing.Build(signing.CtxHPKEKeyBinding,
		signing.Header{Typ: signing.HeaderHPKEKeyBinding, IssuerInstitutionID: r.InstitutionID,
			KeyID: adminKeyID, Alg: signing.Ed25519},
		signing.HPKEKeyBindingPayload{
			RegistryID: r.RegistryID, InstitutionID: r.InstitutionID, KeyID: r.KeyID, Purpose: r.Purpose,
			KEM: hpke.KEMName, PublicKey: r.PublicKey, Environment: r.Environment,
			RegistryNonce: r.RegistryNonce,
		})
}

// PoP is the proof-of-possession signing object the new key signs.
func (r KeyRecord) PoP() ([]byte, error) {
	return signing.Build(signing.CtxKeyRegistrationPoP,
		signing.Header{Typ: signing.HeaderPoP, IssuerInstitutionID: r.InstitutionID, KeyID: r.KeyID, Alg: signing.Ed25519},
		signing.PoPPayload{
			RegistryID: r.RegistryID, InstitutionID: r.InstitutionID, KeyID: r.KeyID, Purpose: r.Purpose,
			Alg: r.Alg, PublicKey: r.PublicKey, Environment: r.Environment, RegistryNonce: r.RegistryNonce,
		})
}

// Continuity is the signing object the key being replaced signs.
func (r KeyRecord) Continuity() ([]byte, error) {
	digest, err := r.Digest()
	if err != nil {
		return nil, err
	}
	return signing.Build(signing.CtxKeyContinuity,
		signing.Header{Typ: signing.HeaderContinuity, IssuerInstitutionID: r.InstitutionID, KeyID: r.PreviousKeyID, Alg: signing.Ed25519},
		signing.ContinuityPayload{
			RegistryID: r.RegistryID, InstitutionID: r.InstitutionID, Purpose: r.Purpose,
			PredecessorKeyID: r.PreviousKeyID, SuccessorKeyID: r.KeyID, RecordDigest: b64(digest),
		})
}

// Cosign is the signing object an institution's admin key signs to approve
// this record.
func (r KeyRecord) Cosign(adminKeyID string) ([]byte, error) {
	digest, err := r.Digest()
	if err != nil {
		return nil, err
	}
	return CosignFor(r.RegistryID, r.InstitutionID, adminKeyID, EntryKeyRegistered, digest)
}

// CosignFor builds the signing object an institution_admin key signs to approve
// a registry action naming its institution: the action, by digest.
func CosignFor(registryID, institutionID, adminKeyID string, t EntryType, digest []byte) ([]byte, error) {
	return signing.Build(signing.CtxInstitutionCosign,
		signing.Header{Typ: signing.HeaderCosign, IssuerInstitutionID: institutionID, KeyID: adminKeyID, Alg: signing.Ed25519},
		signing.CosignPayload{RegistryID: registryID, InstitutionID: institutionID, EntryType: string(t), BodyDigest: b64(digest)})
}

func verifyWith(keyID string, purpose signing.Purpose, public ed25519.PublicKey, ctx signing.Context, signed, sig []byte,
	reason, what string) error {
	if _, err := signing.Verify(signing.Key{KeyID: keyID, Purpose: purpose, Algorithm: signing.Ed25519, Public: public},
		ctx, signed, sig); err != nil {
		return fsm.PreconditionFailed(reason, "the %s does not verify: %v", what, err)
	}
	return nil
}

// Entry bodies for the key lifecycle.

// KeyRegisteredBody is the record and every signature that admits it.
type KeyRegisteredBody struct {
	Record         KeyRecord `json:"record"`
	PoPSignature   string    `json:"pop_signature"`
	AdminKeyID     string    `json:"admin_key_id"`
	AdminSignature string    `json:"admin_signature"`
	// ContinuitySignature is by Record.PreviousKeyID, present exactly when
	// that key was the institution's ACTIVE key of the purpose.
	ContinuitySignature string `json:"continuity_signature"`
	// BindingSignature stands in for the proof of possession when the key
	// registered cannot sign: an hpke_encryption key is X25519, so its
	// institution's admin key asserts it instead, under its own context.
	// Omitted for every other purpose, so earlier entries hash unchanged.
	BindingSignature string `json:"binding_signature,omitempty"`
	SubmittedBy      string `json:"submitted_by"`
	// EmergencyPath is the registry's own finding, not the institution's
	// claim: the key replaces one that worked, without its continuity
	// signature. Its activation waits the emergency rotation delay.
	EmergencyPath bool `json:"emergency_path,omitempty"`
	// EmergencyDelay is how many positions that wait was, recorded here so a
	// replay can check the activation honoured it. A platform that lowers its
	// delay later cannot make an early activation retrospectively correct.
	// Omitted off the emergency path, so entries never on it hash as before.
	EmergencyDelay int64 `json:"emergency_delay,omitempty"`
}

// KeyDecisionBody records governance activating or rejecting a key.
type KeyDecisionBody struct {
	InstitutionID string `json:"institution_id"`
	KeyID         string `json:"key_id"`
	ReasonCode    string `json:"reason_code"`
	DecidedBy     string `json:"decided_by"`
}

// KeyRetirementBody records a key leaving use for its successor.
type KeyRetirementBody struct {
	InstitutionID  string `json:"institution_id"`
	KeyID          string `json:"key_id"`
	SuccessorKeyID string `json:"successor_key_id"`
}

// RevocationRecord is what a revocation says. The institution's admin key
// co-signs it when the institution revokes its own key.
type RevocationRecord struct {
	RegistryID       string `json:"registry_id"`
	InstitutionID    string `json:"institution_id"`
	KeyID            string `json:"key_id"`
	RevocationReason string `json:"revocation_reason"`
	// CompromisedSinceLogSeq is the first log position from which the key's
	// signatures are suspect; set exactly for COMPROMISED.
	CompromisedSinceLogSeq int64 `json:"compromised_since_log_seq,omitempty"`
}

// Cosign is the signing object an institution's admin key signs to revoke
// its own key.
func (r RevocationRecord) Cosign(adminKeyID string) ([]byte, error) {
	_, digest, err := canonicalBody(r)
	if err != nil {
		return nil, err
	}
	return CosignFor(r.RegistryID, r.InstitutionID, adminKeyID, EntryKeyRevoked, digest)
}

// KeyRevokedBody is a revocation and what authorises it.
type KeyRevokedBody struct {
	Record         RevocationRecord `json:"record"`
	InitiatedBy    string           `json:"initiated_by"`
	AdminKeyID     string           `json:"admin_key_id"`
	AdminSignature string           `json:"admin_signature"`
	DecidedBy      string           `json:"decided_by"`
}

// KeyRow is a signing key as the projection holds it.
// RegisteredKey is a key's public bytes as the registry stores them.
//
// It is deliberately not ed25519.PublicKey. An hpke_encryption key is X25519,
// and ed25519.PublicKey is itself defined as []byte — so a plain []byte field
// would assign to it silently and a KEM key could be handed to a signature
// check without the compiler saying a word. A distinct named type makes every
// use state which kind of key it means.
type RegisteredKey []byte

// Signing returns the key as an Ed25519 public key for verification. An
// encryption key is refused: it signs nothing, so it verifies nothing.
func (k KeyRow) Signing() (ed25519.PublicKey, error) {
	if k.Purpose == signing.PurposeHPKEEncryption {
		return nil, fmt.Errorf("trust: key %s is an encryption key; it verifies nothing", k.KeyID)
	}
	if len(k.PublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("trust: key %s is not an Ed25519 public key", k.KeyID)
	}
	return ed25519.PublicKey(k.PublicKey), nil
}

// Encryption returns the key as the X25519 KEM key a package is sealed to.
func (k KeyRow) Encryption() (kem.PublicKey, error) {
	if k.Purpose != signing.PurposeHPKEEncryption {
		return nil, fmt.Errorf("trust: key %s is a %s key, not an encryption key", k.KeyID, k.Purpose)
	}
	return hpke.ParsePublicKeyBytes(k.PublicKey)
}

type KeyRow struct {
	ID                     uuid.UUID
	TenantID               uuid.UUID
	InstitutionID          uuid.UUID
	KeyID                  string
	Purpose                signing.Purpose
	PublicKey              RegisteredKey
	Environment            string
	State                  signingkey.State
	PreviousKeyID          string
	SuccessorKeyID         string
	ValidUntil             time.Time
	RevocationReason       string
	CompromisedSinceLogSeq int64
	RegisteredLogSeq       int64
	ActivatedLogSeq        int64
	RetiringLogSeq         int64
	RetiredLogSeq          int64
	RejectedLogSeq         int64
	RevokedLogSeq          int64
	LastLogSeq             int64
	EmergencyPath          bool
	EmergencyDelay         int64
	// LastEntryHash is the hash of the latest entry about the key (§21.2).
	LastEntryHash []byte
}

// keyRowID derives a key's row id from its registry and key id, so a retried
// registration names the same row.
func keyRowID(registryID, keyID string) uuid.UUID {
	return uuid.NewSHA1(registrationSpace, []byte("signing-key:"+registryID+":"+keyID))
}

const keyColumns = `signing_key_id, tenant_id, institution_id, key_id, purpose, public_key, environment, state,
	coalesce(previous_key_id, ''), coalesce(successor_key_id, ''), valid_until, coalesce(revocation_reason, ''),
	coalesce(compromised_since_log_seq, 0), coalesce(registered_log_seq, 0), coalesce(activated_log_seq, 0),
	coalesce(retiring_log_seq, 0), coalesce(retired_log_seq, 0), coalesce(rejected_log_seq, 0),
	coalesce(revoked_log_seq, 0), coalesce(last_log_seq, 0), emergency_path, emergency_delay,
	coalesce(last_entry_hash, ''::bytea)`

func scanKey(row pgx.Row) (KeyRow, error) {
	var (
		k              KeyRow
		purpose, state string
		pub            []byte
	)
	err := row.Scan(&k.ID, &k.TenantID, &k.InstitutionID, &k.KeyID, &purpose, &pub, &k.Environment, &state,
		&k.PreviousKeyID, &k.SuccessorKeyID, &k.ValidUntil, &k.RevocationReason, &k.CompromisedSinceLogSeq,
		&k.RegisteredLogSeq, &k.ActivatedLogSeq, &k.RetiringLogSeq, &k.RetiredLogSeq, &k.RejectedLogSeq,
		&k.RevokedLogSeq, &k.LastLogSeq, &k.EmergencyPath, &k.EmergencyDelay, &k.LastEntryHash)
	k.Purpose, k.State, k.PublicKey = signing.Purpose(purpose), signingkey.State(state), pub
	return k, err
}

// LoadKey reads one of a registry's institution keys.
func LoadKey(ctx context.Context, db DB, registryID, keyID string) (KeyRow, error) {
	k, err := scanKey(db.QueryRow(ctx, `SELECT `+keyColumns+` FROM signing_keys WHERE registry_id = $1 AND key_id = $2`,
		registryID, keyID))
	if errors.Is(err, pgx.ErrNoRows) {
		return KeyRow{}, fsm.NotFound("key %s is not in the registry", keyID)
	}
	if err != nil {
		return KeyRow{}, fmt.Errorf("trust: read key: %w", err)
	}
	return k, nil
}

// activeKey is an institution's ACTIVE key of a purpose, if it has one.
func activeKey(ctx context.Context, db DB, institutionID uuid.UUID, purpose string) (KeyRow, bool, error) {
	k, err := scanKey(db.QueryRow(ctx, `SELECT `+keyColumns+` FROM signing_keys
		WHERE institution_id = $1 AND purpose = $2 AND state = 'ACTIVE'`, institutionID, purpose))
	if errors.Is(err, pgx.ErrNoRows) {
		return KeyRow{}, false, nil
	}
	if err != nil {
		return KeyRow{}, false, fmt.Errorf("trust: read active key: %w", err)
	}
	return k, true, nil
}

// ActiveKey is an institution's ACTIVE key of a purpose in a registry, if it
// has one: the key issuance signs with.
func ActiveKey(ctx context.Context, db DB, registryID string, institutionID uuid.UUID, purpose signing.Purpose) (KeyRow, bool, error) {
	k, err := scanKey(db.QueryRow(ctx, `SELECT `+keyColumns+` FROM signing_keys
		WHERE registry_id = $1 AND institution_id = $2 AND purpose = $3 AND state = 'ACTIVE'`, registryID, institutionID, string(purpose)))
	if errors.Is(err, pgx.ErrNoRows) {
		return KeyRow{}, false, nil
	}
	if err != nil {
		return KeyRow{}, false, fmt.Errorf("trust: read active key: %w", err)
	}
	return k, true, nil
}

// openKeys are an institution's keys not yet in a terminal state.
func openKeys(ctx context.Context, db DB, registryID string, institutionID uuid.UUID) ([]KeyRow, error) {
	rows, err := db.Query(ctx, `SELECT `+keyColumns+` FROM signing_keys
		WHERE registry_id = $1 AND institution_id = $2 AND state NOT IN ('REJECTED', 'REVOKED') ORDER BY key_id`,
		registryID, institutionID)
	if err != nil {
		return nil, fmt.Errorf("trust: read keys: %w", err)
	}
	defer rows.Close()
	var out []KeyRow
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func keyLock(k KeyRow) applier.LockRef {
	return applier.LockRef{
		Ref:   applier.Ref{AggregateType: signingkey.Machine.Name(), TenantID: k.TenantID, ID: k.ID},
		Table: "signing_keys", IDColumn: "signing_key_id",
	}
}

func keyLocks(keys []KeyRow) []applier.LockRef {
	out := make([]applier.LockRef, 0, len(keys))
	for _, k := range keys {
		out = append(out, keyLock(k))
	}
	return out
}

// recordKeyPosition stores an entry's position in one of a key's log_seq
// columns, and as its latest, with that entry's hash.
func recordKeyPosition(id uuid.UUID, column string) func(context.Context, pgx.Tx, Entry) error {
	return func(ctx context.Context, tx pgx.Tx, e Entry) error {
		_, err := tx.Exec(ctx, fmt.Sprintf(`UPDATE signing_keys SET %s = $2, last_log_seq = $2, last_entry_hash = $3 WHERE signing_key_id = $1`,
			column), id, e.LogSeq, e.EntryHash)
		return err
	}
}

// hadWorkingKey reports whether an institution has ever had an activated key
// of a purpose: whether a key replacing it without a continuity signature is
// on the emergency path.
func hadWorkingKey(ctx context.Context, db DB, institutionID uuid.UUID, purpose string) (bool, error) {
	var had bool
	err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM signing_keys
		WHERE institution_id = $1 AND purpose = $2 AND activated_log_seq IS NOT NULL)`, institutionID, purpose).Scan(&had)
	if err != nil {
		return false, fmt.Errorf("trust: read the institution's keys: %w", err)
	}
	return had, nil
}

// head is the registry's latest position.
func (l *Log) head(ctx context.Context, db DB) (int64, error) {
	var n int64
	if err := db.QueryRow(ctx, `SELECT coalesce(max(log_seq), 0) FROM registry_entries WHERE registry_id = $1`,
		l.registryID).Scan(&n); err != nil {
		return 0, fmt.Errorf("trust: read the registry head: %w", err)
	}
	return n, nil
}

// registrableInstitution is an institution that may register keys: one being
// verified, or active (§30.2).
func registrableInstitution(s institution.State) bool {
	return s == institution.StateActive || s == institution.StatePendingVerification
}

// IssueKeyNonce issues the single-use nonce a new key's proof of possession
// signs. It is returned once.
func (g *Governance) IssueKeyNonce(ctx context.Context, institutionID uuid.UUID, commandID string) (string, time.Time, error) {
	v, err := g.load(ctx, institutionID)
	if err != nil {
		return "", time.Time{}, err
	}
	if !registrableInstitution(v.State) {
		return "", time.Time{}, fsm.PreconditionFailed(ReasonInstitutionNotActive, "institution %s is %s", v.ID, v.State)
	}
	var (
		nonce   string
		expires time.Time
	)
	err = g.log.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx); err != nil {
			return err
		}
		var err error
		nonce, expires, err = g.log.issueNonceIn(ctx, u, v.ID, NoncePurposeKeyRegistration, commandID)
		return err
	})
	return nonce, expires, err
}

// KeyRegistrationRequest is an institution submitting a new key.
type KeyRegistrationRequest struct {
	Record              KeyRecord
	PoPSignature        []byte
	AdminSignature      []byte
	ContinuitySignature []byte
	// BindingSignature is the admin key's assertion of an encryption key,
	// which has no proof of possession to give.
	BindingSignature []byte
	// InstitutionID is the caller's own institution. A record naming another
	// is refused: an institution registers only its own keys.
	InstitutionID uuid.UUID
	Principal     string
	CommandID     string
}

// RegisterKey admits a new key as REGISTERED (§21.4 steps 3–6): its proof of
// possession over an unused registry nonce, the institution_admin
// co-signature, and — when the institution has an ACTIVE key of the purpose —
// that key's continuity signature. Any invalid signature appends nothing.
//
// A key id already registered is a replay if the record is the same key, and
// a conflict otherwise (NAT(key_id)).
func (g *Governance) RegisterKey(ctx context.Context, req KeyRegistrationRequest) (KeyRow, bool, error) {
	r := req.Record
	if strings.TrimSpace(req.Principal) == "" || req.CommandID == "" {
		return KeyRow{}, false, errors.New("trust: a key registration names its principal and command")
	}
	pub, err := r.check(g.log.registryID)
	if err != nil {
		return KeyRow{}, false, err
	}
	if r.InstitutionID != req.InstitutionID.String() {
		return KeyRow{}, false, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "an institution registers only its own keys")
	}
	if existing, err := LoadKey(ctx, g.log.db, g.log.registryID, r.KeyID); err == nil {
		if existing.InstitutionID == req.InstitutionID && string(existing.Purpose) == r.Purpose && bytes.Equal(existing.PublicKey, pub) {
			return existing, true, nil
		}
		return KeyRow{}, false, fsm.PreconditionFailed(ReasonKeyTaken, "key %s is already registered", r.KeyID)
	} else if !fsm.IsCode(err, fsm.CodeNotFound) {
		return KeyRow{}, false, err
	}
	validUntil, _ := time.Parse(time.RFC3339, r.ValidUntil)
	if now := time.Now(); !validUntil.After(now) || validUntil.After(now.Add(MaxKeyLifetime)) {
		return KeyRow{}, false, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "valid_until is in the future and within %s", MaxKeyLifetime)
	}
	v, err := g.load(ctx, req.InstitutionID)
	if err != nil {
		return KeyRow{}, false, err
	}
	if !registrableInstitution(v.State) {
		return KeyRow{}, false, fsm.PreconditionFailed(ReasonInstitutionNotActive, "institution %s is %s", v.ID, v.State)
	}
	if r.Environment != v.Environment {
		return KeyRow{}, false, fsm.PreconditionFailed(ReasonKeyRecordInvalid, "a %s institution registers %s keys", v.Environment, v.Environment)
	}
	body := KeyRegisteredBody{
		Record: r, PoPSignature: b64(req.PoPSignature), AdminKeyID: v.AdminKeyID, AdminSignature: b64(req.AdminSignature),
		ContinuitySignature: b64(req.ContinuitySignature), BindingSignature: b64(req.BindingSignature),
		SubmittedBy: req.Principal,
	}
	if err := verifyRegistration(body, v.AdminKeyID, v.AdminPublicKey, nil, false); err != nil {
		return KeyRow{}, false, err
	}
	nonceID, err := findNonce(ctx, g.log.db, r.RegistryNonce, v.ID, NoncePurposeKeyRegistration)
	if err != nil {
		return KeyRow{}, false, err
	}
	// An admin key's predecessor is the institution's current admin key, which
	// co-signs; other purposes are vouched for by their ACTIVE key.
	admin := signing.Purpose(r.Purpose) == signing.PurposeInstitutionAdmin
	var (
		pred    KeyRow
		hasPred bool
	)
	if !admin {
		if pred, hasPred, err = activeKey(ctx, g.log.db, v.ID, r.Purpose); err != nil {
			return KeyRow{}, false, err
		}
	}

	id := keyRowID(g.log.registryID, r.KeyID)
	var replayed bool
	err = g.log.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		locks := []applier.LockRef{g.institutionLock(v), g.log.nonceLock(nonceID)}
		if hasPred {
			locks = append(locks, keyLock(pred))
		}
		if err := u.Lock(ctx, locks...); err != nil {
			return err
		}
		// Held now: the institution cannot be revoked, nor its active key
		// replaced, until this unit ends.
		cur, _, err := LoadInstitution(ctx, u.Tx(), v.ID)
		if err != nil {
			return err
		}
		if !registrableInstitution(cur.State) {
			return fsm.PreconditionFailed(ReasonInstitutionNotActive, "institution %s is %s", v.ID, cur.State)
		}
		if cur.AdminKeyID != v.AdminKeyID {
			return fsm.Conflict("%s: the institution's admin key changed; sign again", ReasonSuccessionMismatch)
		}
		var predecessor *KeyRow
		if !admin {
			nowPred, nowHas, err := activeKey(ctx, u.Tx(), v.ID, r.Purpose)
			if err != nil {
				return err
			}
			if nowHas != hasPred || nowPred.ID != pred.ID {
				return fsm.Conflict("%s: the institution's active %s key changed; resubmit", ReasonSuccessionMismatch, r.Purpose)
			}
			if hasPred {
				predecessor = &pred
			}
		}
		if err := verifyRegistration(body, v.AdminKeyID, v.AdminPublicKey, predecessor, true); err != nil {
			return err
		}
		if !admin {
			if err := g.previousIsLineage(ctx, u.Tx(), r); err != nil {
				return err
			}
			// The emergency path: a working key is gone, and nothing vouches
			// for its replacement but the admin key.
			//
			// For an encryption key that is every replacement, not only the
			// ones where the old key is already gone. Vouching is signing, and
			// a KEM key cannot sign, so no encryption key can ever vouch for
			// its successor — which means a stolen admin key could otherwise
			// redirect every future delivery the moment it was used. The
			// rotation delay is what makes that visible in the log before it
			// takes effect.
			switch {
			case isEncryption(r.Purpose):
				had, err := hadWorkingKey(ctx, u.Tx(), v.ID, r.Purpose)
				if err != nil {
					return err
				}
				body.EmergencyPath = hasPred || had
			case !hasPred:
				had, err := hadWorkingKey(ctx, u.Tx(), v.ID, r.Purpose)
				if err != nil {
					return err
				}
				body.EmergencyPath = had
			}
			if body.EmergencyPath {
				body.EmergencyDelay = g.emergencyDelay
			}
		}
		// Under the registry head lock, so two registrations cannot both find
		// the same key free.
		if err := g.log.lockHead(ctx, u); err != nil {
			return err
		}
		if err := g.keyMaterialFree(ctx, u.Tx(), r.KeyID, pub); err != nil {
			return err
		}
		if err := g.log.redeemNonceIn(ctx, u, nonceID, req.CommandID+":redeem"); err != nil {
			return err
		}
		res, err := applier.CreateIn(ctx, u, applier.Creation[signingkey.State]{
			Machine: signingkey.Machine, Table: "signing_keys", IDColumn: "signing_key_id",
			ID: id, TenantID: v.TenantID, InstitutionID: &v.ID,
			Command: applier.Command{Trigger: signingkey.TriggerRegister,
				Actor: applier.Actor{Kind: fsm.ActorInstitution, ID: req.Principal}, CommandID: req.CommandID},
			Insert: func(ctx context.Context, tx pgx.Tx, state signingkey.State) error {
				_, err := tx.Exec(ctx, `
					INSERT INTO signing_keys (signing_key_id, tenant_id, institution_id, registry_id, key_id, purpose, alg,
						public_key, environment, state, previous_key_id, valid_until, emergency_path, emergency_delay)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NULLIF($11, ''),$12,$13,$14)`,
					id, v.TenantID, v.ID, g.log.registryID, r.KeyID, r.Purpose, r.Alg, []byte(pub), r.Environment,
					string(state), r.PreviousKeyID, validUntil, body.EmergencyPath, body.EmergencyDelay)
				if isUniqueViolation(err) {
					return fsm.PreconditionFailed(ReasonKeyTaken, "key %s, or its public key, is already registered", r.KeyID)
				}
				return err
			},
		})
		if err != nil || res.Replayed {
			replayed = res.Replayed
			return err
		}
		_, err = g.log.appendAll(ctx, u, []pendingEntry{{t: EntryKeyRegistered, body: body,
			recorded: recordKeyPosition(id, "registered_log_seq")}})
		return err
	})
	if err != nil {
		return KeyRow{}, false, err
	}
	k, err := LoadKey(ctx, g.log.db, g.log.registryID, r.KeyID)
	return k, replayed, err
}

// previousIsLineage checks a named predecessor is the institution's own key of
// the same purpose. When it was ACTIVE, verifyRegistration has already
// required its continuity signature.
func (g *Governance) previousIsLineage(ctx context.Context, db DB, r KeyRecord) error {
	if r.PreviousKeyID == "" {
		return nil
	}
	prev, err := LoadKey(ctx, db, g.log.registryID, r.PreviousKeyID)
	if err != nil || prev.InstitutionID.String() != r.InstitutionID || string(prev.Purpose) != r.Purpose {
		return fsm.PreconditionFailed(ReasonKeyRecordInvalid, "previous_key_id is not this institution's %s key", r.Purpose)
	}
	return nil
}

// verifyRegistration checks every signature a KEY_REGISTERED body carries. The
// registry runs it before appending; a verifier runs it again from the log.
// predecessor is the institution's ACTIVE key of the purpose at that point, or
// nil; its presence decides whether a continuity signature is required. Until
// the active key is known (withPredecessor false), continuity is not judged.
func verifyRegistration(b KeyRegisteredBody, adminKeyID string, adminPub ed25519.PublicKey, predecessor *KeyRow, withPredecessor bool) error {
	r := b.Record
	pub, err := base64.RawURLEncoding.DecodeString(r.PublicKey)
	if err != nil {
		return fsm.PreconditionFailed(ReasonKeyRecordInvalid, "public_key is not base64url")
	}
	if isEncryption(r.Purpose) {
		// A KEM key cannot prove possession of itself, so the admin key
		// asserts it. Refusing a proof of possession here is not pedantry: one
		// that verified would mean the key is a signing key after all, and the
		// registry would be recording something it does not understand.
		if b.PoPSignature != "" {
			return fsm.PreconditionFailed(ReasonPoPInvalid, "an encryption key gives no proof of possession")
		}
		if b.AdminKeyID != adminKeyID {
			return fsm.PreconditionFailed(ReasonCosignInvalid, "the binding is by %q, not the institution's admin key", b.AdminKeyID)
		}
		binding, err := r.Binding(adminKeyID)
		if err != nil {
			return err
		}
		bindSig, _ := base64.RawURLEncoding.DecodeString(b.BindingSignature)
		if err := verifyWith(adminKeyID, signing.PurposeInstitutionAdmin, adminPub, signing.CtxHPKEKeyBinding,
			binding, bindSig, ReasonPoPInvalid, "encryption key binding"); err != nil {
			return err
		}
	} else {
		if b.BindingSignature != "" {
			return fsm.PreconditionFailed(ReasonPoPInvalid, "only an encryption key is registered by a binding")
		}
		pop, err := r.PoP()
		if err != nil {
			return err
		}
		popSig, _ := base64.RawURLEncoding.DecodeString(b.PoPSignature)
		if err := verifyWith(r.KeyID, signing.PurposeKeyRegistration, pub, signing.CtxKeyRegistrationPoP, pop, popSig,
			ReasonPoPInvalid, "proof of possession"); err != nil {
			return err
		}
	}
	if b.AdminKeyID != adminKeyID {
		return fsm.PreconditionFailed(ReasonCosignInvalid, "the co-signature is by %q, not the institution's admin key", b.AdminKeyID)
	}
	cosign, err := r.Cosign(adminKeyID)
	if err != nil {
		return err
	}
	adminSig, _ := base64.RawURLEncoding.DecodeString(b.AdminSignature)
	if err := verifyWith(adminKeyID, signing.PurposeInstitutionAdmin, adminPub, signing.CtxInstitutionCosign, cosign, adminSig,
		ReasonCosignInvalid, "institution_admin co-signature"); err != nil {
		return err
	}
	if isEncryption(r.Purpose) {
		// Nothing can vouch for a replacement encryption key the way a
		// retiring signing key vouches for its successor, because vouching is
		// signing. Rotation therefore always takes the emergency path, and
		// waits out EmergencyRotationDelay before it activates.
		if b.ContinuitySignature != "" {
			return fsm.PreconditionFailed(ReasonContinuityInvalid, "an encryption key cannot vouch for its successor")
		}
		return nil
	}
	if signing.Purpose(r.Purpose) == signing.PurposeInstitutionAdmin {
		// A new admin key replaces the current one, and the current one's
		// co-signature is its consent (§26.2): there is no other voucher.
		if r.PreviousKeyID != adminKeyID {
			return fsm.PreconditionFailed(ReasonSuccessionMismatch, "a new admin key replaces the current one, %s, not %q", adminKeyID, r.PreviousKeyID)
		}
		if b.ContinuitySignature != "" {
			return fsm.PreconditionFailed(ReasonContinuityInvalid, "an admin key is vouched for by the co-signature, not a continuity signature")
		}
		return nil
	}
	if !withPredecessor {
		return nil
	}
	if predecessor == nil {
		if b.ContinuitySignature != "" {
			return fsm.PreconditionFailed(ReasonContinuityInvalid, "a continuity signature names no ACTIVE key")
		}
		return nil
	}
	if r.PreviousKeyID != predecessor.KeyID {
		return fsm.PreconditionFailed(ReasonSuccessionMismatch, "the institution's ACTIVE %s key is %s; the record replaces %q",
			r.Purpose, predecessor.KeyID, r.PreviousKeyID)
	}
	if b.ContinuitySignature == "" {
		return fsm.PreconditionFailed(ReasonContinuityRequired, "replacing ACTIVE key %s needs its continuity signature", predecessor.KeyID)
	}
	cont, err := r.Continuity()
	if err != nil {
		return err
	}
	contSig, _ := base64.RawURLEncoding.DecodeString(b.ContinuitySignature)
	predPub, err := predecessor.Signing()
	if err != nil {
		return fsm.PreconditionFailed(ReasonContinuityInvalid, "%v", err)
	}
	return verifyWith(predecessor.KeyID, signing.PurposeKeyContinuity, predPub, signing.CtxKeyContinuity, cont, contSig,
		ReasonContinuityInvalid, "continuity signature")
}

// KeyDecisionRequest is governance deciding on a key.
type KeyDecisionRequest struct {
	KeyID      string
	ReasonCode string
	Principal  string
	CommandID  string
}

// ActivateKey approves a REGISTERED key (§21.4 step 7). If the institution
// has an ACTIVE key of the same purpose, it must be the one the co-signed
// record replaces, and it moves to RETIRING in the same unit: KEY_RETIRING,
// then KEY_ACTIVATED, so no log position ever has two ACTIVE keys.
func (g *Governance) ActivateKey(ctx context.Context, req KeyDecisionRequest) error {
	if strings.TrimSpace(req.Principal) == "" || req.CommandID == "" {
		return errors.New("trust: a governance decision names its principal and command")
	}
	if req.ReasonCode == "" {
		req.ReasonCode = ReasonKeyApproved
	}
	if !reasonPattern.MatchString(req.ReasonCode) {
		return fsm.PreconditionFailed(ReasonInvalidReasonCode, "a decision names its reason code")
	}
	k, err := LoadKey(ctx, g.log.db, g.log.registryID, req.KeyID)
	if err != nil {
		return err
	}
	v, err := g.load(ctx, k.InstitutionID)
	if err != nil {
		return err
	}
	// Only a key still awaiting activation has a predecessor to retire; for
	// any other, the transition below is a replay or refused.
	var (
		pred    KeyRow
		hasPred bool
	)
	if k.State == signingkey.StateRegistered {
		if pred, hasPred, err = activeKey(ctx, g.log.db, v.ID, string(k.Purpose)); err != nil {
			return err
		}
		if hasPred && pred.KeyID != k.PreviousKeyID {
			return fsm.PreconditionFailed(ReasonSuccessionMismatch, "activating %s would retire %s, which its registration does not replace",
				k.KeyID, pred.KeyID)
		}
	}
	return g.log.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		locks := []applier.LockRef{g.institutionLock(v), keyLock(k)}
		if hasPred {
			locks = append(locks, keyLock(pred))
		}
		if err := u.Lock(ctx, locks...); err != nil {
			return err
		}
		cur, _, err := LoadInstitution(ctx, u.Tx(), v.ID)
		if err != nil {
			return err
		}
		if cur.State != institution.StateActive {
			return fsm.PreconditionFailed(ReasonInstitutionNotActive, "institution %s is %s", v.ID, cur.State)
		}
		admin := k.Purpose == signing.PurposeInstitutionAdmin
		if admin && k.State == signingkey.StateRegistered && k.PreviousKeyID != cur.AdminKeyID {
			return fsm.PreconditionFailed(ReasonSuccessionMismatch, "the institution's admin key is now %s; %s replaces %s",
				cur.AdminKeyID, k.KeyID, k.PreviousKeyID)
		}
		if k.EmergencyPath && k.State == signingkey.StateRegistered {
			head, err := g.log.head(ctx, u.Tx())
			if err != nil {
				return err
			}
			// The delay this key was registered under, not the one configured
			// now: lowering the setting must not release a key already waiting.
			if head+1 < k.RegisteredLogSeq+k.EmergencyDelay {
				return fsm.PreconditionFailed(ReasonRotationDelay, "key %s is on the emergency path and activates from registry position %d",
					k.KeyID, k.RegisteredLogSeq+k.EmergencyDelay)
			}
		}
		if k.State == signingkey.StateRegistered {
			nowPred, nowHas, err := activeKey(ctx, u.Tx(), v.ID, string(k.Purpose))
			if err != nil {
				return err
			}
			if nowHas != hasPred || nowPred.ID != pred.ID {
				return fsm.Conflict("%s: the institution's active %s key changed; retry", ReasonSuccessionMismatch, k.Purpose)
			}
		}
		var entries []pendingEntry
		if hasPred {
			res, err := applier.ApplyIn(ctx, u, applier.Change[signingkey.State]{
				Machine: signingkey.Machine, Table: "signing_keys", IDColumn: "signing_key_id",
				ID: pred.ID, TenantID: pred.TenantID, InstitutionID: &v.ID,
				Columns: map[string]any{"retiring_at": applier.Now, "successor_key_id": k.KeyID},
				Command: applier.Command{Trigger: signingkey.TriggerBeginRetiring, Actor: g.log.service(),
					CommandID: req.CommandID + ":retire-predecessor", ReasonCodes: []string{RevocationSuperseded}},
			})
			if err != nil {
				return err
			}
			if !res.Replayed {
				entries = append(entries, pendingEntry{t: EntryKeyRetiring,
					body:     KeyRetirementBody{InstitutionID: v.ID.String(), KeyID: pred.KeyID, SuccessorKeyID: k.KeyID},
					recorded: recordKeyPosition(pred.ID, "retiring_log_seq")})
			}
		}
		res, err := applier.ApplyIn(ctx, u, applier.Change[signingkey.State]{
			Machine: signingkey.Machine, Table: "signing_keys", IDColumn: "signing_key_id",
			ID: k.ID, TenantID: k.TenantID, InstitutionID: &v.ID,
			Command: applier.Command{Trigger: signingkey.TriggerActivate, Actor: governance(req.Principal),
				CommandID: req.CommandID, ReasonCodes: []string{req.ReasonCode}},
		})
		if err != nil || res.Replayed {
			return err
		}
		if admin {
			// From here the institution's co-signatures are this key's.
			if _, err := u.Tx().Exec(ctx, `UPDATE institutions SET admin_key_id = $2, admin_public_key = $3 WHERE institution_id = $1`,
				v.ID, k.KeyID, []byte(k.PublicKey)); err != nil {
				return err
			}
		}
		entries = append(entries, pendingEntry{t: EntryKeyActivated,
			body:     KeyDecisionBody{InstitutionID: v.ID.String(), KeyID: k.KeyID, ReasonCode: req.ReasonCode, DecidedBy: req.Principal},
			recorded: recordKeyPosition(k.ID, "activated_log_seq")})
		_, err = g.log.appendAll(ctx, u, entries)
		return err
	})
}

// RejectKey refuses a REGISTERED key.
func (g *Governance) RejectKey(ctx context.Context, req KeyDecisionRequest) error {
	if !reasonPattern.MatchString(req.ReasonCode) {
		return fsm.PreconditionFailed(ReasonInvalidReasonCode, "a decision names its reason code")
	}
	if strings.TrimSpace(req.Principal) == "" || req.CommandID == "" {
		return errors.New("trust: a governance decision names its principal and command")
	}
	k, err := LoadKey(ctx, g.log.db, g.log.registryID, req.KeyID)
	if err != nil {
		return err
	}
	return g.log.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, keyLock(k)); err != nil {
			return err
		}
		pe, err := rejectKeyIn(ctx, u, k, governance(req.Principal), req.ReasonCode, req.Principal, req.CommandID)
		if err != nil || pe == nil {
			return err
		}
		_, err = g.log.appendAll(ctx, u, []pendingEntry{*pe})
		return err
	})
}

func rejectKeyIn(ctx context.Context, u *applier.Unit, k KeyRow, actor applier.Actor, reason, principal, commandID string) (*pendingEntry, error) {
	res, err := applier.ApplyIn(ctx, u, applier.Change[signingkey.State]{
		Machine: signingkey.Machine, Table: "signing_keys", IDColumn: "signing_key_id",
		ID: k.ID, TenantID: k.TenantID, InstitutionID: &k.InstitutionID,
		Command: applier.Command{Trigger: signingkey.TriggerReject, Actor: actor, CommandID: commandID, ReasonCodes: []string{reason}},
	})
	if err != nil || res.Replayed {
		return nil, err
	}
	return &pendingEntry{t: EntryKeyRejected,
		body:     KeyDecisionBody{InstitutionID: k.InstitutionID.String(), KeyID: k.KeyID, ReasonCode: reason, DecidedBy: principal},
		recorded: recordKeyPosition(k.ID, "rejected_log_seq")}, nil
}

// RetireDue retires RETIRING keys whose grace window has elapsed (§30.2),
// returning how many moved. In-flight issuance on a retiring key arrives with
// P1.7; until then nothing holds a key in RETIRING.
func (g *Governance) RetireDue(ctx context.Context, grace time.Duration, limit int) (int, error) {
	rows, err := g.log.db.Query(ctx, `SELECT `+keyColumns+` FROM signing_keys
		WHERE registry_id = $1 AND state = 'RETIRING' AND retiring_at <= now() - make_interval(secs => $2)
		ORDER BY retiring_at LIMIT $3`, g.log.registryID, grace.Seconds(), limit)
	if err != nil {
		return 0, fmt.Errorf("trust: find keys to retire: %w", err)
	}
	var due []KeyRow
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			rows.Close()
			return 0, err
		}
		due = append(due, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	var n int
	for _, k := range due {
		moved := false
		err := g.log.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
			if err := u.Lock(ctx, keyLock(k)); err != nil {
				return err
			}
			res, err := applier.ApplyIn(ctx, u, applier.Change[signingkey.State]{
				Machine: signingkey.Machine, Table: "signing_keys", IDColumn: "signing_key_id",
				ID: k.ID, TenantID: k.TenantID, InstitutionID: &k.InstitutionID,
				Command: applier.Command{Trigger: signingkey.TriggerRetire, Actor: g.log.service(), CommandID: "retire:" + k.ID.String()},
			})
			if err != nil || res.Replayed {
				return err
			}
			moved = true
			_, err = g.log.appendAll(ctx, u, []pendingEntry{{t: EntryKeyRetired,
				body:     KeyRetirementBody{InstitutionID: k.InstitutionID.String(), KeyID: k.KeyID, SuccessorKeyID: k.SuccessorKeyID},
				recorded: recordKeyPosition(k.ID, "retired_log_seq")}})
			return err
		})
		// A key revoked meanwhile is no longer RETIRING: nothing to do.
		if fsm.IsCode(err, fsm.CodeIllegalTransition) {
			continue
		}
		if err != nil {
			return n, err
		}
		if moved {
			n++
		}
	}
	return n, nil
}

// KeyRevocationRequest is an institution revoking its own key, co-signed by
// its admin key.
type KeyRevocationRequest struct {
	Record         RevocationRecord
	AdminSignature []byte
	// InstitutionID is the caller's own institution.
	InstitutionID uuid.UUID
	Principal     string
	CommandID     string
}

// RevokeKey revokes an institution's own key on its admin key's co-signature.
// A key of another institution is not found.
func (g *Governance) RevokeKey(ctx context.Context, req KeyRevocationRequest) error {
	r := req.Record
	if r.RegistryID != g.log.registryID || r.InstitutionID != req.InstitutionID.String() {
		return fsm.PreconditionFailed(ReasonRevocationInvalid, "the record names another registry or institution")
	}
	switch r.RevocationReason {
	case RevocationSuperseded, RevocationCompromised, RevocationAdministrative:
	default:
		return fsm.PreconditionFailed(ReasonRevocationInvalid, "an institution revokes its key as SUPERSEDED, COMPROMISED or ADMINISTRATIVE")
	}
	k, err := LoadKey(ctx, g.log.db, g.log.registryID, r.KeyID)
	if err != nil {
		return err
	}
	if k.InstitutionID != req.InstitutionID {
		return fsm.NotFound("key %s is not in the registry", r.KeyID)
	}
	v, err := g.load(ctx, k.InstitutionID)
	if err != nil {
		return err
	}
	if err := notCurrentAdmin(k, v); err != nil {
		return err
	}
	signed, err := r.Cosign(v.AdminKeyID)
	if err != nil {
		return err
	}
	if err := verifyWith(v.AdminKeyID, signing.PurposeInstitutionAdmin, v.AdminPublicKey, signing.CtxInstitutionCosign,
		signed, req.AdminSignature, ReasonCosignInvalid, "institution_admin co-signature"); err != nil {
		return err
	}
	return g.revokeKey(ctx, k, KeyRevokedBody{Record: r, InitiatedBy: InitiatedByInstitution, AdminKeyID: v.AdminKeyID,
		AdminSignature: b64(req.AdminSignature), DecidedBy: req.Principal},
		applier.Actor{Kind: fsm.ActorInstitution, ID: req.Principal}, req.CommandID)
}

// KeyCompromiseRequest is governance declaring a key compromised on the
// emergency path, without the institution's co-signature (§21.6).
type KeyCompromiseRequest struct {
	KeyID                  string
	CompromisedSinceLogSeq int64
	Principal              string
	CommandID              string
}

// DeclareKeyCompromise revokes a key as COMPROMISED from a log position.
func (g *Governance) DeclareKeyCompromise(ctx context.Context, req KeyCompromiseRequest) error {
	k, err := LoadKey(ctx, g.log.db, g.log.registryID, req.KeyID)
	if err != nil {
		return err
	}
	v, err := g.load(ctx, k.InstitutionID)
	if err != nil {
		return err
	}
	if err := notCurrentAdmin(k, v); err != nil {
		return err
	}
	return g.revokeKey(ctx, k, KeyRevokedBody{
		Record: RevocationRecord{RegistryID: g.log.registryID, InstitutionID: k.InstitutionID.String(), KeyID: k.KeyID,
			RevocationReason: RevocationCompromised, CompromisedSinceLogSeq: req.CompromisedSinceLogSeq},
		InitiatedBy: InitiatedByGovernance, DecidedBy: req.Principal,
	}, governance(req.Principal), req.CommandID)
}

// notCurrentAdmin refuses to revoke the key an institution co-signs with: it
// would leave the institution unable to act, and still naming a revoked key.
// A current admin key is replaced by registering its successor. If it is lost
// or compromised, governance suspends the institution; replacing it without
// its consent is the emergency path, which Phase 2 adds with its delay.
func notCurrentAdmin(k KeyRow, v InstitutionRow) error {
	if k.Purpose == signing.PurposeInstitutionAdmin && k.KeyID == v.AdminKeyID {
		return fsm.PreconditionFailed(ReasonKeyIsCurrentAdmin,
			"%s is the institution's current admin key: register its successor, or have governance suspend the institution", k.KeyID)
	}
	return nil
}

func (g *Governance) revokeKey(ctx context.Context, k KeyRow, body KeyRevokedBody, actor applier.Actor, commandID string) error {
	if strings.TrimSpace(actor.ID) == "" || commandID == "" {
		return errors.New("trust: a revocation names its principal and command")
	}
	if err := g.checkCompromisePosition(ctx, k, body.Record); err != nil {
		return err
	}
	return g.log.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, keyLock(k)); err != nil {
			return err
		}
		pe, err := revokeKeyIn(ctx, u, k, body, actor, commandID)
		if err != nil || pe == nil {
			return err
		}
		_, err = g.log.appendAll(ctx, u, []pendingEntry{*pe})
		return err
	})
}

// checkCompromisePosition requires a compromise to name a position between the
// key's registration and now: the earliest from which its signatures are
// suspect. Credentials receipted before it stay valid; after it, suspect.
func (g *Governance) checkCompromisePosition(ctx context.Context, k KeyRow, r RevocationRecord) error {
	if r.RevocationReason != RevocationCompromised {
		if r.CompromisedSinceLogSeq != 0 {
			return fsm.PreconditionFailed(ReasonCompromisePosition, "only a compromise names compromised_since_log_seq")
		}
		return nil
	}
	head, err := g.log.head(ctx, g.log.db)
	if err != nil {
		return err
	}
	if r.CompromisedSinceLogSeq < k.RegisteredLogSeq || r.CompromisedSinceLogSeq > head {
		return fsm.PreconditionFailed(ReasonCompromisePosition,
			"compromised_since_log_seq must lie between the key's registration (%d) and the registry head (%d)", k.RegisteredLogSeq, head)
	}
	return nil
}

func revokeKeyIn(ctx context.Context, u *applier.Unit, k KeyRow, body KeyRevokedBody, actor applier.Actor, commandID string) (*pendingEntry, error) {
	cols := map[string]any{"revocation_reason": body.Record.RevocationReason, "revoked_at": applier.Now}
	if body.Record.CompromisedSinceLogSeq != 0 {
		cols["compromised_since_log_seq"] = body.Record.CompromisedSinceLogSeq
	}
	res, err := applier.ApplyIn(ctx, u, applier.Change[signingkey.State]{
		Machine: signingkey.Machine, Table: "signing_keys", IDColumn: "signing_key_id",
		ID: k.ID, TenantID: k.TenantID, InstitutionID: &k.InstitutionID, Columns: cols,
		Command: applier.Command{Trigger: signingkey.TriggerRevoke, Actor: actor, CommandID: commandID,
			ReasonCodes: []string{body.Record.RevocationReason}},
	})
	if err != nil || res.Replayed {
		return nil, err
	}
	return &pendingEntry{t: EntryKeyRevoked, body: body, recorded: recordKeyPosition(k.ID, "revoked_log_seq")}, nil
}

// keyMaterialFree refuses a key id or a public key the registry already holds,
// as an institution's admin key or as a signing key: one key, one owner, one
// purpose.
func (g *Governance) keyMaterialFree(ctx context.Context, db DB, keyID string, public []byte) error {
	var taken bool
	if err := db.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM institutions WHERE registry_id = $1 AND (admin_key_id = $2 OR admin_public_key = $3))
		    OR EXISTS (SELECT 1 FROM signing_keys WHERE registry_id = $1 AND (key_id = $2 OR public_key = $3))`,
		g.log.registryID, keyID, public).Scan(&taken); err != nil {
		return fmt.Errorf("trust: check key material: %w", err)
	}
	if taken {
		return fsm.PreconditionFailed(ReasonKeyTaken, "key %s, or its public key, is already in the registry", keyID)
	}
	return nil
}

// errKeysChanged means a key was registered while an institution was being
// closed; the decision runs again with it included.
var errKeysChanged = errors.New("trust: the institution's keys changed while it was being closed")

// cascadeKeys revokes or rejects every open key of an institution being
// revoked or rejected, inside its unit, for reason. locked are the keys the
// unit locked.
func (g *Governance) cascadeKeys(ctx context.Context, u *applier.Unit, v InstitutionRow, locked []KeyRow, reason, principal, commandID string) ([]pendingEntry, error) {
	now, err := openKeys(ctx, u.Tx(), g.log.registryID, v.ID)
	if err != nil {
		return nil, err
	}
	held := map[uuid.UUID]bool{}
	for _, k := range locked {
		held[k.ID] = true
	}
	var out []pendingEntry
	for _, k := range now {
		if !held[k.ID] {
			return nil, errKeysChanged
		}
		cmd := commandID + ":key:" + k.KeyID
		var pe *pendingEntry
		if k.State == signingkey.StateRegistered {
			pe, err = rejectKeyIn(ctx, u, k, governance(principal), reason, principal, cmd)
		} else {
			pe, err = revokeKeyIn(ctx, u, k, KeyRevokedBody{
				Record: RevocationRecord{RegistryID: g.log.registryID, InstitutionID: v.ID.String(), KeyID: k.KeyID,
					RevocationReason: reason},
				InitiatedBy: InitiatedByGovernance, DecidedBy: principal,
			}, governance(principal), cmd)
		}
		if err != nil {
			return nil, err
		}
		if pe != nil {
			out = append(out, *pe)
		}
	}
	return out, nil
}
