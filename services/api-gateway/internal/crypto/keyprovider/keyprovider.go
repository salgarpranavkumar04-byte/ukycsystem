// Package keyprovider is the only place key material is read from storage.
//
// Everything above it works with wrapped data keys and never sees a KEK
// (docs/phase-1/07-encryption.md §22.6, ADR-010). The boundary is enforced, not
// just documented: the depguard rule `keyprovider-only-secrets` fails the build
// if any other package under internal/crypto imports os.
//
// # Why unwrapping is authorised, not just possible
//
// Holding the key is not a reason to use it. Every unwrap carries a purpose of
// use, checked against a static table of what each purpose may open and who may
// ask (§22.7), and writes an audit record whether it succeeded or was denied.
// Without that, "the platform can decrypt customer documents" would be a
// capability with no record of when it was used — which is the thing an auditor
// asks about first.
package keyprovider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"ukyc/services/api-gateway/internal/crypto/envelope"
)

// KEKPurpose separates keys by the kind of data they protect, so that a
// compromise of one class does not reach another (§22.6).
type KEKPurpose string

const (
	PurposePII                KEKPurpose = "pii"
	PurposeBiometric          KEKPurpose = "biometric"
	PurposeDocument           KEKPurpose = "document"
	PurposeBiometricEphemeral KEKPurpose = "biometric_ephemeral"
)

// KEKPurposes lists every purpose, in a stable order.
func KEKPurposes() []KEKPurpose {
	return []KEKPurpose{PurposePII, PurposeBiometric, PurposeDocument, PurposeBiometricEphemeral}
}

// Valid reports whether a purpose is one the system defines.
func (p KEKPurpose) Valid() bool {
	for _, known := range KEKPurposes() {
		if p == known {
			return true
		}
	}
	return false
}

// WrappedDEK is a data key encrypted under an institution's KEK.
//
// This is what the database stores. The plaintext data key exists only inside a
// request, and never in a column, a log or a cache.
type WrappedDEK struct {
	DEKID              string
	OwnerInstitutionID string
	Purpose            KEKPurpose
	KEKID              string
	KEKVersion         int
	WrapNonce          []byte
	WrappedKey         []byte
}

// wrapAAD renders the binding this wrapped key was created under.
func (w WrappedDEK) wrapAAD() envelope.WrapAAD {
	return envelope.WrapAAD{
		DEKID:              w.DEKID,
		OwnerInstitutionID: w.OwnerInstitutionID,
		Purpose:            string(w.Purpose),
		KEKID:              w.KEKID,
		KEKVersion:         w.KEKVersion,
	}
}

// DecryptAuthorization is why an unwrap is being asked for (§22.6).
type DecryptAuthorization struct {
	// TenantID is the tenant whose audit chain records the unwrap. Chains are
	// per tenant, so an unwrap that cannot name one cannot be accounted for.
	TenantID string
	// Principal is the tenant principal or platform service identity asking.
	Principal string
	// PrincipalKind is which of those it is; the purpose table gates on it.
	PrincipalKind PrincipalKind
	// InstitutionID is the institution on whose behalf the data is used.
	InstitutionID string
	PurposeOfUse  PurposeOfUse
	ObjectType    string
	ObjectID      string
	// BasisRef points at what makes this lawful — an authorization id, a
	// session id, a consent id. Recorded, not interpreted, in Phase 1A.
	BasisRef  string
	RequestID string
}

// Errors callers distinguish.
var (
	// ErrUnauthorized means the purpose of use does not permit this unwrap.
	ErrUnauthorized = errors.New("keyprovider: this purpose of use does not permit unwrapping this key")
	// ErrNoSuchKEK means the keyring has no such key.
	ErrNoSuchKEK = errors.New("keyprovider: no such key-encryption key")
	// ErrRateLimited means the principal has unwrapped too often.
	ErrRateLimited = errors.New("keyprovider: unwrap rate limit exceeded")
	// ErrReadQuotaExceeded means this reviewer has read their allowance of
	// customers' claims for the window (TH-21).
	ErrReadQuotaExceeded = errors.New("keyprovider: read quota exceeded")
)

// KeyProvider is the custody boundary (§22.6).
//
// Phase 1 has one implementation, backed by a local keyring. Phase 2 replaces
// it with OpenBao Transit and Phase 6 with a KMS or HSM; nothing above this
// interface changes when it does, which is the reason it exists now.
type KeyProvider interface {
	// WrapDEK encrypts a data key under the owner's current KEK.
	WrapDEK(ctx context.Context, owner string, purpose KEKPurpose, dekID string, dek []byte) (WrappedDEK, error)
	// UnwrapDEK decrypts a data key, subject to authorization.
	UnwrapDEK(ctx context.Context, w WrappedDEK, authz DecryptAuthorization) ([]byte, error)
	// RewrapDEK moves a wrapped key to the current KEK version without
	// touching any ciphertext encrypted under it.
	RewrapDEK(ctx context.Context, w WrappedDEK) (WrappedDEK, error)
	// CurrentKEK reports the KEK new wraps will use.
	CurrentKEK(ctx context.Context, owner string, purpose KEKPurpose) (kekID string, version int, err error)
}

// UnwrapRecord is what an unwrap attempt writes to the audit trail (§22.7).
//
// It carries no plaintext, and no field of it can hold one: an audit record
// that could contain the decrypted value would defeat the encryption it exists
// to account for.
type UnwrapRecord struct {
	TenantID           string
	DEKID              string
	OwnerInstitutionID string
	KEKPurpose         KEKPurpose
	PurposeOfUse       PurposeOfUse
	Principal          string
	PrincipalKind      PrincipalKind
	InstitutionID      string
	ObjectType         string
	ObjectID           string
	BasisRef           string
	RequestID          string
	// Outcome is SUCCESS or DENIED. A denial is audited as carefully as a
	// success: a run of denials is what an attempted misuse looks like.
	Outcome    string
	ReasonCode string
	At         time.Time
}

// Outcomes for UnwrapRecord.
const (
	OutcomeSuccess = "SUCCESS"
	OutcomeDenied  = "DENIED"
)

// AuditSink records unwrap attempts.
//
// Required, not optional: a provider built without one would be able to decrypt
// without leaving a trace, and that is precisely the capability the audit
// design exists to constrain.
type AuditSink interface {
	RecordUnwrap(ctx context.Context, rec UnwrapRecord) error
}

// Limiter bounds how often a principal may unwrap. Biometric and document keys
// are rate-limited per principal; exceeding the limit is an alert (§22.7).
type Limiter interface {
	// Allow reports whether this principal may unwrap now.
	Allow(principal string, purpose KEKPurpose) bool
}

// ReadQuota bounds how many customers one person may look at (TH-21).
//
// It is a different control from Limiter and both are kept. A rate limit asks
// "is this too fast", is counted in process, and is a brake on a loop. A quota
// asks "is this too many", is counted where the record of it survives a
// restart, and is a brake on a person working steadily through a customer base.
// A reviewer reading one file a minute for a day defeats the first and is
// exactly what the second is for.
//
// It is asked only about purposes a human acts under; machine paths have their
// own limits and no customer behind them to protect.
type ReadQuota interface {
	// Allow reports whether this principal may read another customer. An error
	// is not a refusal to answer but a reason to refuse the read: see the
	// guard.
	Allow(ctx context.Context, tenantID, principal string, use PurposeOfUse) (bool, error)
}

// quotaed reports whether a purpose of use is one a person acts under, and so
// one a quota applies to.
func quotaed(use PurposeOfUse) bool { return use == UseCDDReview }

// validate checks an authorization is complete enough to be recorded.
func (a DecryptAuthorization) validate() error {
	for name, v := range map[string]string{
		"tenant id":      a.TenantID,
		"principal":      a.Principal,
		"institution id": a.InstitutionID,
		"object type":    a.ObjectType,
		"object id":      a.ObjectID,
	} {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("keyprovider: authorization needs a %s", name)
		}
	}
	// The purpose of use is deliberately not checked here. authorize reports it
	// with its own reason code, and a denial that says AUTHORIZATION_INCOMPLETE
	// when the real problem is an unrecognised purpose sends whoever reads the
	// audit trail looking in the wrong place.
	if !a.PrincipalKind.Known() {
		return fmt.Errorf("keyprovider: %q is not a known principal kind", a.PrincipalKind)
	}
	return nil
}
