package service

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/policy"
)

// The retention scheduler (§41.7, P2.9).
//
// Phase 1 built the mechanism — purge by key destruction, legal hold, the
// PURGE_PENDING retry — and left the schedule implied. What a verified
// session's documents do is already decided by their block's lifecycle; what
// was never decided is what happens to the documents of a session that did
// not verify. Until now they sat STAGED_ENCRYPTED for ever. These two sweeps
// read the institution's `retain_rejected` and act on it.

// retentionOf is the schedule of the institution that owns a record: its
// current policy's, or the defaults when it has none loaded.
func (s sweeps) retentionOf(institutionID uuid.UUID) policy.Retention {
	if s.policies == nil {
		return policy.DefaultRetention
	}
	p, err := s.policies.Current(institutionID)
	if err != nil {
		return policy.DefaultRetention
	}
	return p.Retention()
}

// settleRejectedMaterials decides, once, what becomes of the raw material of a
// session that ended without verifying: kept until a date, or purged.
func (s sweeps) settleRejectedMaterials(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT m.tenant_id, m.material_id FROM raw_document_materials m
		  JOIN verification_sessions vs ON vs.session_id = m.session_id
		 WHERE `+fmt.Sprintf(scoped, "m")+` AND m.material_id > $3
		   AND m.state = 'STAGED_ENCRYPTED'
		   AND vs.state IN ('REJECTED', 'EXPIRED', 'CANCELLED')
		 ORDER BY m.material_id LIMIT $2`,
		func(it item) error {
			var institutionID uuid.UUID
			if err := s.pool.QueryRow(ctx, `
				SELECT institution_id FROM raw_document_materials WHERE material_id = $1`, it.id).
				Scan(&institutionID); err != nil {
				return fmt.Errorf("service: read material owner: %w", err)
			}
			r := s.retentionOf(institutionID)
			if r.RetainRejected {
				return s.materials.RetainUntil(ctx, it.tenant, it.id, time.Now().Add(r.RejectedPeriod),
					"sweep:retain-rejected:"+it.id.String())
			}
			return s.materials.SchedulePurge(ctx, it.tenant, it.id, "sweep:purge-rejected:"+it.id.String())
		})
}

// expireRetainedMaterials schedules the purge of material kept until a date
// that has passed. Material a block owns has no date of its own — it goes when
// its block is purged — and material under legal hold is not RETAINED, so
// neither is touched here.
func (s sweeps) expireRetainedMaterials(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT tenant_id, material_id FROM raw_document_materials m
		 WHERE `+fmt.Sprintf(scoped, "m")+` AND m.material_id > $3
		   AND state = 'RETAINED' AND retention_until IS NOT NULL AND retention_until <= now()
		 ORDER BY m.material_id LIMIT $2`,
		func(it item) error {
			return s.materials.SchedulePurge(ctx, it.tenant, it.id, "sweep:retention-elapsed:"+it.id.String())
		})
}
