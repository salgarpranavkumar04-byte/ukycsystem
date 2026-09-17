package consent_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit/audittest"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

type fixture struct {
	pool     *pgxpool.Pool
	tenantID uuid.UUID
	instID   uuid.UUID
	consents *consent.Consents
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		t.Skip("Skipping consent test: set APP_DSN")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(context.Background()); err != nil {
		t.Skipf("Skipping: %v", err)
	}
	key := func(p string) []byte { return []byte("consent-test-" + p + "-key-0123456789abcdefghijklm") }
	keys, err := digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent: key("event"), digest.PurposeAudit: key("audit"),
		digest.PurposeIndex: key("index"), digest.PurposeScoring: key("scoring"),
	})
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	app, err := applier.New(pool, keys, applier.WithOutbox(outbox.Enqueuer{}))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}
	consents, err := consent.NewConsents(app, pool, "svc_orchestrator")
	if err != nil {
		t.Fatalf("NewConsents: %v", err)
	}
	f := &fixture{pool: pool, tenantID: uuid.Must(uuid.NewV7()), instID: uuid.Must(uuid.NewV7()), consents: consents}
	f.exec(t, `INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','consent test')`, f.tenantID)
	f.exec(t, `INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
		VALUES ($1,$2,$3,'Consent Bank','ACTIVE','dev')`, f.instID, f.tenantID, "LEI-"+f.instID.String())
	return f
}

func (f *fixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("exec: %v\n%s", err, sql)
	}
}

func (f *fixture) session(t *testing.T, state string) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	f.exec(t, `INSERT INTO verification_sessions (session_id, tenant_id, institution_id, session_type, subtype,
		state, check_plan_version, created_by, expires_at)
		VALUES ($1,$2,$3,'ONBOARDING_FULL','INITIAL',$4,'plan-v1','prin_1', now() + interval '1 day')`, id, f.tenantID, f.instID, state)
	return id
}

func (f *fixture) grant(session uuid.UUID, typ consent.Type, validFor time.Duration) (uuid.UUID, error) {
	return f.consents.Grant(context.Background(), consent.GrantRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: session, Type: typ,
		TextVersion: "bank-consent-text-v3", Principal: "prin_channel",
		ValidUntil: time.Now().Add(validFor), CommandID: uuid.NewString(),
	})
}

func (f *fixture) state(t *testing.T, id uuid.UUID) string {
	t.Helper()
	var s string
	if err := f.pool.QueryRow(context.Background(), `SELECT state FROM consents WHERE consent_id = $1`, id).Scan(&s); err != nil {
		t.Fatalf("read consent: %v", err)
	}
	return s
}

func TestAnOnboardingConsentIsGrantedOncePerSessionAndType(t *testing.T) {
	f := newFixture(t)
	session := f.session(t, "DOCUMENT_PENDING")

	id, err := f.grant(session, consent.TypeSourceDocumentFetch, time.Hour)
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	again, err := f.grant(session, consent.TypeSourceDocumentFetch, 2*time.Hour)
	if err != nil || again != id {
		t.Fatalf("a repeat grant: %s %v, want the standing consent %s", again, err, id)
	}
	if other, err := f.grant(session, consent.TypeBiometricAuth, time.Hour); err != nil || other == id {
		t.Fatalf("another type in the same session: %s %v", other, err)
	}

	if _, err := f.grant(f.session(t, "REJECTED"), consent.TypeBiometricAuth, time.Hour); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("consent for an ended session: %v", err)
	}
	if _, err := f.grant(session, consent.Type("TRANSFER_DISCLOSURE"), time.Hour); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("a Phase 1B consent type: %v", err)
	}
	if _, err := f.grant(session, consent.TypeBiometricReuseEnrollment, -time.Minute); err == nil {
		t.Fatal("a consent valid until the past was recorded")
	}

	var actor string
	if err := f.pool.QueryRow(context.Background(), `
		SELECT a.actor_type FROM audit_records a JOIN domain_events e ON e.event_id = a.event_id
		 WHERE e.aggregate_id = $1`, id).Scan(&actor); err != nil || actor != "INSTITUTION" {
		t.Fatalf("grant audited as %q (%v)", actor, err)
	}
}

func TestASingleUseConsentIsConsumedOnce(t *testing.T) {
	f := newFixture(t)
	session := f.session(t, "DOCUMENT_PENDING")
	fetch, _ := f.grant(session, consent.TypeSourceDocumentFetch, time.Hour)
	enrollment, _ := f.grant(session, consent.TypeBiometricReuseEnrollment, time.Hour)
	check := uuid.Must(uuid.NewV7())

	if err := f.consents.Consume(context.Background(), f.tenantID, fetch, check, uuid.NewString()); err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if f.state(t, fetch) != "CONSUMED" {
		t.Fatal("consent not consumed")
	}
	if err := f.consents.Consume(context.Background(), f.tenantID, fetch, uuid.Must(uuid.NewV7()), uuid.NewString()); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("a second use: %v", err)
	}
	if err := f.consents.Consume(context.Background(), f.tenantID, enrollment, check, uuid.NewString()); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("consuming enrollment consent: %v", err)
	}
	if _, err := f.grant(session, consent.TypeSourceDocumentFetch, time.Hour); !fsm.IsCode(err, fsm.CodeConflict) {
		t.Fatalf("re-granting a consumed consent: %v", err)
	}
}

func TestAConsentEndsByRevocationOrExpiry(t *testing.T) {
	f := newFixture(t)
	session := f.session(t, "DOCUMENT_PENDING")
	auth, _ := f.grant(session, consent.TypeBiometricAuth, time.Hour)
	inst := applier.Actor{Kind: fsm.ActorInstitution, ID: "prin_channel"}

	if err := f.consents.Revoke(context.Background(), consent.RevokeRequest{TenantID: f.tenantID, ConsentID: auth, Actor: inst,
		Reason: "CHANGED_MIND", CommandID: uuid.NewString()}); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("a revocation reason outside §30.15: %v", err)
	}
	if err := f.consents.Expire(context.Background(), f.tenantID, auth, uuid.NewString()); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("expiring a valid consent: %v", err)
	}
	if err := f.consents.Revoke(context.Background(), consent.RevokeRequest{TenantID: f.tenantID, ConsentID: auth, Actor: inst,
		Reason: consent.ReasonHolderRevoked, CommandID: uuid.NewString()}); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if f.state(t, auth) != "REVOKED" {
		t.Fatal("consent not revoked")
	}
	if err := f.consents.Consume(context.Background(), f.tenantID, auth, uuid.Must(uuid.NewV7()), uuid.NewString()); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("using a revoked consent: %v", err)
	}

	brief, _ := f.grant(session, consent.TypeSourceDocumentFetch, 1100*time.Millisecond)
	time.Sleep(1200 * time.Millisecond)
	if err := f.consents.Consume(context.Background(), f.tenantID, brief, uuid.Must(uuid.NewV7()), uuid.NewString()); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("using a consent past its validity: %v", err)
	}
	if err := f.consents.Expire(context.Background(), f.tenantID, brief, uuid.NewString()); err != nil {
		t.Fatalf("Expire: %v", err)
	}
	if f.state(t, brief) != "EXPIRED" {
		t.Fatal("consent not expired")
	}

	// The scope and validity of a consent are never edited.
	_, err := f.pool.Exec(context.Background(), `UPDATE consents SET valid_until = valid_until + interval '1 year' WHERE consent_id = $1`, auth)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("extending a consent in place: %v", err)
	}
	if err := audittest.VerifyTenant(t, f.pool, f.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}
