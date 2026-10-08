package keyprovider

import (
	"context"
	"fmt"
	"time"
)

// guard is everything that must happen around an unwrap, whatever holds the
// key: the authorization check, the rate limit, and the audit record that is
// written whichever way it goes.
//
// It exists because there is now more than one KeyProvider — a development
// keyring of files and OpenBao Transit — and these rules are not the key
// store's business. A second provider that re-implemented the purpose-of-use
// table would be a second place for it to be wrong, and the two would drift
// the first time one was changed. So the providers differ only in how they
// open a wrapped key; everything that decides *whether* to is here.
type guard struct {
	audit   AuditSink
	limiter Limiter
	quota   ReadQuota
	now     func() time.Time
}

// unwrap runs the checks, calls open only if they all pass, and records the
// attempt either way.
//
// open is the provider's own work: load a key file and decrypt, or ask OpenBao
// to decrypt. It is called at most once, and only after authorization.
func (g guard) unwrap(ctx context.Context, w WrappedDEK, authz DecryptAuthorization,
	open func(context.Context) ([]byte, error)) ([]byte, error) {
	record := UnwrapRecord{
		TenantID:           authz.TenantID,
		DEKID:              w.DEKID,
		OwnerInstitutionID: w.OwnerInstitutionID,
		KEKPurpose:         w.Purpose,
		PurposeOfUse:       authz.PurposeOfUse,
		Principal:          authz.Principal,
		PrincipalKind:      authz.PrincipalKind,
		InstitutionID:      authz.InstitutionID,
		ObjectType:         authz.ObjectType,
		ObjectID:           authz.ObjectID,
		BasisRef:           authz.BasisRef,
		RequestID:          authz.RequestID,
		At:                 g.now().UTC(),
	}

	deny := func(reason string, err error) ([]byte, error) {
		record.Outcome, record.ReasonCode = OutcomeDenied, reason
		// A failure to record is itself a reason to refuse: an unwrap that
		// leaves no trace is exactly what this is here to prevent.
		if auditErr := g.audit.RecordUnwrap(ctx, record); auditErr != nil {
			return nil, fmt.Errorf("keyprovider: could not record a denied unwrap: %w", auditErr)
		}
		return nil, err
	}

	if err := authz.validate(); err != nil {
		return deny(ReasonMalformedRequest, err)
	}
	if !w.Purpose.Valid() {
		return deny(ReasonKeyPurposeDenied, fmt.Errorf("keyprovider: %q is not a known key purpose", w.Purpose))
	}
	if allowed, reason := authorize(w, authz); !allowed {
		return deny(reason, fmt.Errorf("%w: %s may not open a %s key for %s",
			ErrUnauthorized, authz.PurposeOfUse, w.Purpose, authz.PrincipalKind))
	}
	if g.limiter != nil && rateLimited(w.Purpose) && !g.limiter.Allow(authz.Principal, w.Purpose) {
		return deny(ReasonRateLimited, ErrRateLimited)
	}
	// A reviewer's allowance of customers (TH-21). Checked here rather than at
	// the two routes that read claims today, so a path added tomorrow is
	// covered by having been written at all.
	if g.quota != nil && quotaed(authz.PurposeOfUse) {
		allowed, err := g.quota.Allow(ctx, authz.TenantID, authz.Principal, authz.PurposeOfUse)
		if err != nil {
			// Fail closed, as the audit write already does: no record, no key;
			// no count, no key. A control that opens when its store is
			// unreachable is a control an attacker can turn off.
			return deny(ReasonQuotaUnavailable, fmt.Errorf("keyprovider: read quota unavailable: %w", err))
		}
		if !allowed {
			return deny(ReasonReadQuotaExceeded, ErrReadQuotaExceeded)
		}
	}

	dek, err := open(ctx)
	if err != nil {
		return deny(ReasonKeyPurposeDenied, err)
	}

	record.Outcome = OutcomeSuccess
	if auditErr := g.audit.RecordUnwrap(ctx, record); auditErr != nil {
		// Same rule as for a denial: no record, no key.
		return nil, fmt.Errorf("keyprovider: could not record an unwrap: %w", auditErr)
	}
	return dek, nil
}
