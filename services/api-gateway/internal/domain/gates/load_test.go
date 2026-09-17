package gates_test

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/verification"
)

func TestLoadBuildsTheGateInputFromTheDatabase(t *testing.T) {
	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		t.Skip("Skipping gate loader test: set APP_DSN")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Skipf("Skipping: %v", err)
	}

	tenant, inst, session, ovdID := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	checkID := uuid.Must(uuid.NewV7())
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("fixture: %v\n%s", err, sql)
		}
	}

	exec(`INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','gates test')`, tenant)
	exec(`INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
		VALUES ($1,$2,$3,'Bank','ACTIVE','dev')`, inst, tenant, "LEI-"+inst.String())
	exec(`INSERT INTO verification_sessions (session_id, tenant_id, institution_id, session_type, subtype, state,
		check_plan_version, created_by, expires_at)
		VALUES ($1,$2,$3,'ONBOARDING_FULL','INITIAL','IDENTITY_VERIFIED','plan-v1','prin', now() + interval '1 day')`, session, tenant, inst)
	exec(`INSERT INTO wrapped_deks (dek_id, owner_institution_id, purpose, kek_id, kek_version, wrap_nonce, wrapped_key)
		VALUES ($1,$2,'pii','kek',1,'\x00','\x00')`, "dek_"+ovdID.String(), inst)
	exec(`INSERT INTO ovd_records (ovd_id, tenant_id, institution_id, session_id, source_type, source_provider_class,
		document_type, document_issuer_id, source_ref, normalised_claims_ct, claims_dek_id, claim_names, state)
		VALUES ($1,$2,$3,$4,'SIGNED_SOURCE_PULL','STAND_IN','DRIVING_LICENCE','issuer','src-1','\x00',$5,'{}','VERIFYING')`,
		ovdID, tenant, inst, session, "dek_"+ovdID.String())
	exec(`INSERT INTO verification_checks (check_id, tenant_id, session_id, check_type, subject_ref, attempt_no,
		attempt_cap, state, provider_id) VALUES ($1,$2,$3,'DOCUMENT_SOURCE_SIGNATURE',$4,1,3,'COMPLETED','p')`,
		checkID, tenant, session, ovdID.String())
	insertEvidence := func(check *uuid.UUID, typ, result, state string, consumer *uuid.UUID) uuid.UUID {
		id := uuid.Must(uuid.NewV7())
		exec(`INSERT INTO evidence (evidence_id, tenant_id, institution_id, session_id, check_id, evidence_type, context,
			result, provider_id, provider_version, provider_class, thresholds_version, input_digest,
			input_digest_key_version, observed_at, valid_until, state, consumed_by)
			VALUES ($1,$2,$3,$4,$5,$6,'INITIAL_KYC',$7,'p','1','STAND_IN','t',$8,1, now() - interval '1 minute',
			        now() + interval '1 hour',$9,$10)`,
			id, tenant, inst, session, check, typ, result, make([]byte, 32), state, consumer)
		return id
	}
	sig := insertEvidence(&checkID, "DOCUMENT_SOURCE_SIGNATURE", "PASS", "ACTIVE", nil)
	superseded := insertEvidence(nil, "SANCTIONS_SCREENING", "UNKNOWN", "SUPERSEDED", nil)

	in, err := gates.Load(ctx, pool, tenant, session, "dev")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if in.SessionType != gates.SessionFull || in.At.IsZero() {
		t.Fatalf("session type %q at %v", in.SessionType, in.At)
	}
	if len(in.IdentityDocuments) != 1 || in.IdentityDocuments[0] != ovdID.String() {
		t.Fatalf("identity documents %v, want the driving licence", in.IdentityDocuments)
	}
	if len(in.Evidence) != 1 || in.Evidence[0].ID != sig {
		t.Fatalf("loaded evidence %+v; only ACTIVE records count", in.Evidence)
	}
	if in.Evidence[0].SubjectRef != ovdID.String() {
		t.Fatalf("evidence subject is %q; the per-document gates need it", in.Evidence[0].SubjectRef)
	}
	if in.Evidence[0].Type != verification.EvidenceDocumentSourceSignature {
		t.Fatalf("evidence type %s", in.Evidence[0].Type)
	}
	for _, e := range in.Evidence {
		if e.ID == superseded {
			t.Fatal("superseded evidence was loaded as live")
		}
	}

	// Another tenant's session reads as absent.
	if _, err := gates.Load(ctx, pool, uuid.Must(uuid.NewV7()), session, "dev"); err == nil {
		t.Fatal("a session was loaded under the wrong tenant")
	}
}
