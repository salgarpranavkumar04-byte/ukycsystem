//go:build dev

package standin_test

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/outbox"
	"ukyc/services/api-gateway/internal/providers/standin"
)

// Stand-in findings, through the real worker, into the real evidence table.
// Provenance.Validate approximates the database's constraints; this is what
// proves every stand-in finding is one the database actually accepts.

func TestStandInFindingsAreAcceptedByTheEvidenceTable(t *testing.T) {
	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		t.Skip("Skipping stand-in integration test: set APP_DSN")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Skipf("Skipping: PostgreSQL unreachable: %v", err)
	}

	tenantID, instID, sessionID := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','standin test')`, []any{tenantID}},
		{`INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
		  VALUES ($1,$2,$3,'Test Bank','ACTIVE','dev')`, []any{instID, tenantID, "LEI-" + instID.String()}},
		{`INSERT INTO verification_sessions (session_id, tenant_id, institution_id, session_type, subtype, state,
		  check_plan_version, created_by, expires_at)
		  VALUES ($1,$2,$3,'ONBOARDING_FULL','INITIAL','IDENTITY_PENDING','plan-v1','prin_test', now() + interval '1 day')`,
			[]any{sessionID, tenantID, instID}},
	} {
		if _, err := pool.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatalf("fixture: %v", err)
		}
	}

	keys, err := digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent:   []byte("standin-it-event-key-0123456789abcd"),
		digest.PurposeAudit:   []byte("standin-it-audit-key-0123456789abcd"),
		digest.PurposeIndex:   []byte("standin-it-index-key-0123456789abcd"),
		digest.PurposeScoring: []byte("standin-it-scoring-key-0123456789ab"),
	})
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	app, err := applier.New(pool, keys, applier.WithOutbox(outbox.Enqueuer{}))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}
	checks, err := verification.NewChecks(app, pool, keys, "svc_orchestrator")
	if err != nil {
		t.Fatalf("NewChecks: %v", err)
	}
	providers, err := standin.All("dev", verification.ThresholdsV0)
	if err != nil {
		t.Fatalf("standin.All: %v", err)
	}
	worker, err := verification.NewCheckWorker(checks, providers, app, pool, verification.WorkerConfig{
		Name: "standin-it", Timeout: 5 * time.Second, Lease: 35 * time.Second,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewCheckWorker: %v", err)
	}

	cases := []struct {
		typ      verification.EvidenceType
		provider string
		subject  string
		want     string
	}{
		{verification.EvidenceLiveness, standin.LivenessID, "fx-pass-001", "PASS"},
		{verification.EvidenceLiveness, standin.LivenessID, "fx-spoof-005:c2", "FAIL"},
		{verification.EvidenceLiveness, standin.LivenessID, "fx-lowquality-007", "UNKNOWN"},
		{verification.EvidenceIdentityMatch, standin.MatchID, "fx-mismatch-006", "FAIL"},
		{verification.EvidenceBiometricAuth, standin.BiometricAuthID, "fx-pass-001", "PASS"},
		{verification.EvidenceSanctionsScreening, standin.ScreeningID, "fx-sanctions-010", "FAIL"},
	}

	for _, tc := range cases {
		t.Run(string(tc.typ)+"/"+tc.subject, func(t *testing.T) {
			ref, err := checks.Schedule(ctx, verification.ScheduleRequest{
				TenantID: tenantID, InstitutionID: instID, SessionID: sessionID,
				CheckType: tc.typ, SubjectRef: tc.subject, ProviderID: tc.provider,
				AttemptCap: 2, CommandID: uuid.NewString(),
			})
			if err != nil {
				t.Fatalf("Schedule: %v", err)
			}
			if err := worker.Run(ctx, ref); err != nil {
				t.Fatalf("Run: %v", err)
			}

			var (
				result, class, sigStatus string
				modelID                  *string
			)
			err = pool.QueryRow(ctx, `
				SELECT result, provider_class, response_signature_status, model_id
				  FROM evidence WHERE check_id = $1`, ref.CheckID).
				Scan(&result, &class, &sigStatus, &modelID)
			if err != nil {
				t.Fatalf("no evidence was recorded for a stand-in check: %v", err)
			}
			if result != tc.want {
				t.Fatalf("recorded %s, want %s", result, tc.want)
			}
			if class != "STAND_IN" || sigStatus != "VERIFIED" {
				t.Fatalf("recorded class=%s signature=%s", class, sigStatus)
			}
			if (tc.typ == verification.EvidenceLiveness || tc.typ == verification.EvidenceIdentityMatch) && modelID == nil {
				t.Fatal("an ML-shaped stand-in finding was stored without model provenance")
			}
		})
	}
}
