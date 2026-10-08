package credential

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Abusive mass revocation by an issuer (TH-19).
//
// An institution that issues credentials can also unmake them, and an issuer
// that revokes its whole book at once has done something no customer asked for.
// The threat model's response is to suspend or revoke the issuer, which is a
// governance decision; this is the part that notices.
//
// # Why it notices and does not act
//
// Suspending an issuer automatically on a count would hand anyone who can cause
// revocations a lever to take an institution offline — a detection control
// turned into a denial of service. A customer whose credential was wrongly
// revoked is harmed; a bank cut off from issuing because somebody provoked a
// threshold is harmed too, and by us. So this writes a record a human acts on.
//
// # Why it compares an issuer with itself
//
// A large issuer revoking fifty in an hour is Tuesday. A small one revoking
// fifty has emptied its book. A single platform-wide threshold is either so
// high it never fires for the small issuer or so low it fires constantly for
// the large one, and both ways it stops being read.

// AuditRevocationSpike is the record a spike leaves. It names the issuer and
// the counts, and nothing about any customer: which credentials were revoked is
// already in the status events, and repeating it here would put a list of
// affected people in an alert.
const AuditRevocationSpike = "ISSUER_REVOCATION_SPIKE"

// Reason codes on the record.
const (
	ReasonRevocationSpike = "REVOCATION_SPIKE"
	ReasonFirstActivity   = "NO_PRIOR_WINDOW"
)

// RevocationWatch compares each issuer's recent revocations with its own.
type RevocationWatch struct {
	app    *applier.Applier
	db     DB
	window time.Duration
	floor  int
	ratio  int
	logger *slog.Logger
}

// NewRevocationWatch builds the watch.
//
// floor is the number below which nothing is a spike, because an issuer
// revoking three credentials has not done anything worth waking anyone for.
// ratio is how many times its own previous window an issuer may exceed.
func NewRevocationWatch(app *applier.Applier, db DB, window time.Duration, floor, ratio int,
	logger *slog.Logger) (*RevocationWatch, error) {
	switch {
	case app == nil || db == nil:
		return nil, fmt.Errorf("credential: the revocation watch needs an applier and a database")
	case window <= 0:
		return nil, fmt.Errorf("credential: the revocation watch needs a window")
	case floor <= 0:
		return nil, fmt.Errorf("credential: a floor of %d would make every revocation a spike", floor)
	case ratio <= 0:
		return nil, fmt.Errorf("credential: a ratio of %d would make every revocation a spike", ratio)
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &RevocationWatch{app: app, db: db, window: window, floor: floor, ratio: ratio, logger: logger}, nil
}

type issuerRevocations struct {
	tenant, issuer uuid.UUID
	recent, prior  int
}

// Check looks at the last window and records what it finds. It returns how many
// spikes it recorded.
func (w *RevocationWatch) Check(ctx context.Context, tenants []uuid.UUID) (int, error) {
	var filter any
	if len(tenants) > 0 {
		filter = tenants
	}
	now := time.Now().UTC()
	rows, err := w.db.Query(ctx, `
		SELECT e.tenant_id, c.institution_id,
		       count(*) FILTER (WHERE e.at > $2) AS recent,
		       count(*) FILTER (WHERE e.at <= $2) AS prior
		  FROM credential_status_events e
		  JOIN credentials c ON c.credential_id = e.credential_id
		 WHERE e.status = 'REVOKED' AND e.at > $3
		   AND ($1::uuid[] IS NULL OR e.tenant_id = ANY ($1::uuid[]))
		 GROUP BY 1, 2`,
		filter, now.Add(-w.window), now.Add(-2*w.window))
	if err != nil {
		return 0, fmt.Errorf("credential: count revocations: %w", err)
	}
	var found []issuerRevocations
	for rows.Next() {
		var r issuerRevocations
		if err := rows.Scan(&r.tenant, &r.issuer, &r.recent, &r.prior); err != nil {
			rows.Close()
			return 0, fmt.Errorf("credential: read a revocation count: %w", err)
		}
		found = append(found, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	recorded := 0
	for _, r := range found {
		spike, why := w.judge(r)
		if !spike {
			continue
		}
		if err := w.record(ctx, r, why); err != nil {
			return recorded, err
		}
		recorded++
	}
	return recorded, nil
}

// judge decides whether a window is a spike for this issuer.
func (w *RevocationWatch) judge(r issuerRevocations) (bool, string) {
	if r.recent < w.floor {
		return false, ""
	}
	if r.prior == 0 {
		// Nothing to compare with. Past the floor and out of nowhere is worth
		// a look, and saying which of the two tests fired is what lets whoever
		// reads it decide how much to care.
		return true, ReasonFirstActivity
	}
	return r.recent > r.prior*w.ratio, ReasonRevocationSpike
}

func (w *RevocationWatch) record(ctx context.Context, r issuerRevocations, why string) error {
	w.logger.WarnContext(ctx, "issuer revocation spike",
		"institution_id", r.issuer.String(), "recent", r.recent, "prior", r.prior)
	return w.app.Audit(ctx, applier.AuditEntry{
		TenantID:    r.tenant,
		AuditType:   AuditRevocationSpike,
		Actor:       applier.Actor{Kind: fsm.ActorService, ID: "svc_revocation-watch"},
		TargetType:  "institution",
		TargetID:    r.issuer.String(),
		Outcome:     audit.OutcomeSuccess,
		ReasonCodes: []string{why},
		Payload: map[string]any{
			"institution_id": r.issuer.String(),
			"recent":         r.recent,
			"prior":          r.prior,
			"window_seconds": int64(w.window.Seconds()),
			"floor":          w.floor,
			"ratio":          w.ratio,
		},
	})
}
