package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// AuditMismatch is the audit type of a reconciliation finding.
const AuditMismatch = "SIGNING_LOG_MISMATCH"

// LogSource is a signing agent, as reconciliation reads it.
type LogSource interface {
	SigningLog(ctx context.Context) ([]agent.LogRecord, error)
}

// Runner reconciles the trust agent's signing log with the registry on the
// gateway's schedule. Each finding is reported once per process: to the log,
// at error level when critical, and on the platform tenant's audit chain.
type Runner struct {
	db         trust.DB
	registryID string
	source     LogSource
	app        *applier.Applier
	platform   uuid.UUID
	logger     *slog.Logger
	settle     time.Duration

	mu       sync.Mutex
	reported map[string]bool
}

// NewRunner builds a runner for one registry and its trust agent.
func NewRunner(db trust.DB, registryID string, source LogSource, app *applier.Applier, platform uuid.UUID, logger *slog.Logger) (*Runner, error) {
	if db == nil || source == nil || app == nil || platform == uuid.Nil || registryID == "" {
		return nil, errors.New("reconcile: a runner needs the registry, its trust agent, an applier and the platform tenant")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Runner{db: db, registryID: registryID, source: source, app: app, platform: platform, logger: logger,
		settle: DefaultSettle, reported: map[string]bool{}}, nil
}

// Run reconciles once and returns how many new findings it reported.
func (r *Runner) Run(ctx context.Context) (int, error) {
	entries, err := trust.Entries(ctx, r.db, r.registryID, 1, 0)
	if err != nil {
		return 0, err
	}
	checkpoints, err := trust.Checkpoints(ctx, r.db, r.registryID)
	if err != nil {
		return 0, err
	}
	receipts, err := trust.StoredReceipts(ctx, r.db, r.registryID)
	if err != nil {
		return 0, err
	}
	readAt := time.Now()
	// Only now the log: everything in the registry snapshot was logged first.
	records, err := r.source.SigningLog(ctx)
	if err != nil {
		return 0, fmt.Errorf("reconcile: read the trust agent's signing log: %w", err)
	}
	report := TrustAgent(Snapshot{Entries: entries, Checkpoints: checkpoints, Receipts: receipts, RegistryReadAt: readAt,
		Log: records, Settle: r.settle})

	var n int
	for _, f := range report.Findings {
		r.mu.Lock()
		seen := r.reported[f.ID()]
		r.mu.Unlock()
		if seen {
			continue
		}
		if err := r.report(ctx, f); err != nil {
			return n, err
		}
		r.mu.Lock()
		r.reported[f.ID()] = true
		r.mu.Unlock()
		n++
	}
	return n, nil
}

func (r *Runner) report(ctx context.Context, f Finding) error {
	attrs := []any{"kind", string(f.Kind), "severity", string(f.Severity), "ctx", f.Ctx, "object_sha256", f.ObjectHash,
		"key_id", f.KeyID, "log_seq", f.LogSeq, "agent_counter", f.AgentCounter}
	if f.Severity == Critical {
		r.logger.Error("signing-log reconciliation: a registry signature the trust agent never made", attrs...)
	} else {
		r.logger.Warn("signing-log reconciliation: a trust-agent signature the registry does not hold", attrs...)
	}
	return r.app.Audit(ctx, applier.AuditEntry{
		TenantID: r.platform, AuditType: AuditMismatch,
		Actor:      applier.Actor{Kind: fsm.ActorService, ID: "svc_reconcile"},
		TargetType: "signing_log", TargetID: fmt.Sprintf("%s:%d:%d", r.registryID, f.LogSeq, f.AgentCounter),
		Outcome: audit.OutcomeFailed, ReasonCodes: []string{string(f.Kind)},
		Payload: map[string]any{"severity": string(f.Severity), "ctx": f.Ctx, "object_sha256": f.ObjectHash, "key_id": f.KeyID,
			"log_seq": f.LogSeq, "agent_counter": f.AgentCounter},
	})
}
