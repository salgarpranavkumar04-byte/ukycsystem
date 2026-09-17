// Package custody connects key custody to the rest of the kernel.
//
// The key provider refuses to be built without an audit sink, and refuses to
// hand out a key whose unwrap cannot be recorded (ADR-010). This package is the
// sink that makes those refusals mean something: every unwrap attempt,
// successful or denied, becomes a DEK_UNWRAPPED record on the tenant's
// hash-chained audit trail (docs/phase-1/07-encryption.md §22.7).
package custody

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// AuditDEKUnwrapped is the audit type of every unwrap attempt.
const AuditDEKUnwrapped = "DEK_UNWRAPPED"

// UseReasonPrefix marks the purpose of use inside reason_codes.
//
// The purpose is the most important fact about an unwrap — why the data was
// opened — so it must be queryable, not only covered by the payload digest.
// The audit record has no dedicated column for it; a prefixed reason code keeps
// it searchable without a schema change for a single field.
const UseReasonPrefix = "USE_"

// UnwrapAudit writes unwrap attempts to the audit chain.
type UnwrapAudit struct {
	app *applier.Applier
}

// NewUnwrapAudit builds the sink.
func NewUnwrapAudit(app *applier.Applier) (*UnwrapAudit, error) {
	if app == nil {
		return nil, errors.New("custody: an applier is required")
	}
	return &UnwrapAudit{app: app}, nil
}

// RecordUnwrap implements keyprovider.AuditSink.
//
// It records no key material and no plaintext, and has nowhere to put either:
// the entry carries identifiers, the purpose and the outcome. The payload the
// digest covers repeats the same identifiers.
func (u *UnwrapAudit) RecordUnwrap(ctx context.Context, rec keyprovider.UnwrapRecord) error {
	tenantID, err := uuid.Parse(rec.TenantID)
	if err != nil {
		// Without a tenant there is no chain to write to. Returning an error
		// makes the provider refuse the unwrap, which is the right outcome.
		return fmt.Errorf("custody: an unwrap record needs a tenant: %w", err)
	}

	outcome := audit.OutcomeSuccess
	reasons := []string{UseReasonPrefix + string(rec.PurposeOfUse)}
	if rec.Outcome == keyprovider.OutcomeDenied {
		outcome = audit.OutcomeDenied
		if rec.ReasonCode != "" {
			reasons = append(reasons, rec.ReasonCode)
		}
	}

	return u.app.Audit(ctx, applier.AuditEntry{
		TenantID:    tenantID,
		AuditType:   AuditDEKUnwrapped,
		Actor:       applier.Actor{Kind: actorKind(rec.PrincipalKind), ID: rec.Principal},
		TargetType:  rec.ObjectType,
		TargetID:    rec.ObjectID,
		Outcome:     outcome,
		ReasonCodes: reasons,
		RequestID:   rec.RequestID,
		Payload: map[string]any{
			"dek_id":               rec.DEKID,
			"kek_purpose":          string(rec.KEKPurpose),
			"purpose_of_use":       string(rec.PurposeOfUse),
			"owner_institution_id": rec.OwnerInstitutionID,
			"institution_id":       rec.InstitutionID,
			"basis_ref":            rec.BasisRef,
		},
	})
}

func actorKind(k keyprovider.PrincipalKind) fsm.ActorKind {
	switch k {
	case keyprovider.KindService:
		return fsm.ActorService
	case keyprovider.KindInstitution, keyprovider.KindInstitutionAdmin:
		return fsm.ActorInstitution
	}
	// An unknown kind is still recorded, under the most privileged-sounding
	// class, rather than dropped: the provider has already refused it.
	return fsm.ActorGovernance
}
