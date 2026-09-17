package auth_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/auth"
)

func pool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		dsn = os.Getenv("POSTGRES_DSN")
	}
	if dsn == "" || dsn == "postgres://dummy" {
		t.Skip("Skipping auth store test: set APP_DSN to the ukyc_app connection string")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	p, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := p.Ping(ctx); err != nil {
		p.Close()
		t.Skipf("Skipping auth store test: PostgreSQL is not reachable: %v", err)
	}
	t.Cleanup(p.Close)
	return p
}

type fixture struct {
	pool     *pgxpool.Pool
	store    *auth.Store
	tenantID uuid.UUID
	instID   uuid.UUID
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	p := pool(t)
	store, err := auth.NewStore(p)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	f := &fixture{
		pool:     p,
		store:    store,
		tenantID: uuid.Must(uuid.NewV7()),
		instID:   uuid.Must(uuid.NewV7()),
	}

	ctx := context.Background()
	if _, err := p.Exec(ctx,
		`INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE',$2)`,
		f.tenantID, "auth test "+f.tenantID.String()[:8]); err != nil {
		t.Fatalf("insert tenant: %v", err)
	}
	if _, err := p.Exec(ctx, `
		INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment, can_issue, can_rely)
		VALUES ($1,$2,$3,'Test Bank','ACTIVE','dev',true,false)`,
		f.instID, f.tenantID, "LEI-"+f.instID.String()); err != nil {
		t.Fatalf("insert institution: %v", err)
	}
	return f
}

// mint creates a principal and returns the plaintext key.
func (f *fixture) mint(t *testing.T, status string, roles []string, expiresAt *time.Time, environment string) string {
	t.Helper()

	key, err := auth.GenerateKey(environment)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := f.pool.Exec(context.Background(), `
		INSERT INTO api_principals (principal_id, tenant_id, label, key_prefix, key_hash, roles, status, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		uuid.Must(uuid.NewV7()), f.tenantID, "test key", key.Prefix, key.Hash, roles, status, expiresAt); err != nil {
		t.Fatalf("insert principal: %v", err)
	}
	return key.Plaintext
}

func TestAnActiveKeyAuthenticatesWithItsTenantAndRoles(t *testing.T) {
	f := newFixture(t)
	plaintext := f.mint(t, "ACTIVE", []string{"onboarding", "reviewer"}, nil, "dev")

	principal, err := f.store.Authenticate(context.Background(), plaintext)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}

	if principal.TenantID != f.tenantID {
		t.Fatalf("tenant is %s, want %s", principal.TenantID, f.tenantID)
	}
	if !principal.HasRole(auth.RoleOnboarding) || !principal.HasRole(auth.RoleReviewer) {
		t.Fatalf("roles are %v, want onboarding and reviewer", principal.Roles)
	}
	if principal.HasRole(auth.RoleGovernance) {
		t.Fatal("a role the key does not hold was granted")
	}

	// Capabilities come from the institution row, not from the key.
	if principal.InstitutionID == nil || *principal.InstitutionID != f.instID {
		t.Fatalf("institution is %v, want %s", principal.InstitutionID, f.instID)
	}
	if !principal.CanIssue || principal.CanRely {
		t.Fatalf("capabilities are issue=%v rely=%v, want true/false from the institution row",
			principal.CanIssue, principal.CanRely)
	}
}

func TestARotatingKeyStillAuthenticates(t *testing.T) {
	// Rotation overlaps by design: the old key must keep working until the
	// operator has deployed the new one (§24.1).
	f := newFixture(t)
	plaintext := f.mint(t, "ROTATING", []string{"onboarding"}, nil, "dev")

	if _, err := f.store.Authenticate(context.Background(), plaintext); err != nil {
		t.Fatalf("a ROTATING key was refused: %v", err)
	}
}

func TestKeysThatMustNotAuthenticate(t *testing.T) {
	f := newFixture(t)

	past := time.Now().Add(-time.Hour)
	cases := map[string]string{
		"revoked":           f.mint(t, "REVOKED", []string{"onboarding"}, nil, "dev"),
		"expired":           f.mint(t, "ACTIVE", []string{"onboarding"}, &past, "dev"),
		"wrong environment": f.mint(t, "ACTIVE", []string{"onboarding"}, nil, "prod"),
	}

	for name, plaintext := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := f.store.Authenticate(context.Background(), plaintext); err == nil {
				t.Fatalf("a %s key authenticated", name)
			}
		})
	}
}

func TestAnUnknownPrefixAndAWrongSecretAreBothRefused(t *testing.T) {
	f := newFixture(t)
	real := f.mint(t, "ACTIVE", []string{"onboarding"}, nil, "dev")

	// A well-formed key nobody issued.
	unknown, err := auth.GenerateKey("dev")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := f.store.Authenticate(context.Background(), unknown.Plaintext); !errors.Is(err, auth.ErrUnknownKey) {
		t.Fatalf("got %v, want ErrUnknownKey", err)
	}

	// The right prefix with the wrong secret. This is the case a prefix-only
	// check would wave through.
	forged := real[:len(real)-4] + "AAAA"
	if _, err := f.store.Authenticate(context.Background(), forged); err == nil {
		t.Fatal("a key with the right prefix and a wrong secret authenticated")
	}
}

func TestOnePrincipalCannotAuthenticateAsAnotherTenant(t *testing.T) {
	a := newFixture(t)
	b := newFixture(t)

	keyA := a.mint(t, "ACTIVE", []string{"onboarding"}, nil, "dev")
	keyB := b.mint(t, "ACTIVE", []string{"onboarding"}, nil, "dev")

	pa, err := a.store.Authenticate(context.Background(), keyA)
	if err != nil {
		t.Fatalf("Authenticate A: %v", err)
	}
	pb, err := b.store.Authenticate(context.Background(), keyB)
	if err != nil {
		t.Fatalf("Authenticate B: %v", err)
	}

	if pa.TenantID == pb.TenantID {
		t.Fatal("two keys from different tenants authenticated to the same tenant")
	}
	if pa.ID == pb.ID {
		t.Fatal("two keys authenticated to the same principal")
	}
}

func TestTouchLastUsedRecordsUse(t *testing.T) {
	f := newFixture(t)
	plaintext := f.mint(t, "ACTIVE", []string{"onboarding"}, nil, "dev")

	principal, err := f.store.Authenticate(context.Background(), plaintext)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if err := f.store.TouchLastUsed(context.Background(), principal.ID); err != nil {
		t.Fatalf("TouchLastUsed: %v", err)
	}

	var lastUsed *time.Time
	if err := f.pool.QueryRow(context.Background(),
		`SELECT last_used_at FROM api_principals WHERE principal_id = $1`, principal.ID).Scan(&lastUsed); err != nil {
		t.Fatalf("read last_used_at: %v", err)
	}
	if lastUsed == nil {
		t.Fatal("last_used_at was not recorded")
	}
}

func TestTheRolesConstraintRefusesAnUnknownRole(t *testing.T) {
	// The Go closed set and the database constraint must agree; a typo has to
	// fail at write time rather than silently granting nothing.
	f := newFixture(t)
	key, err := auth.GenerateKey("dev")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	_, err = f.pool.Exec(context.Background(), `
		INSERT INTO api_principals (principal_id, tenant_id, label, key_prefix, key_hash, roles, status)
		VALUES ($1,$2,'bad roles',$3,$4,$5,'ACTIVE')`,
		uuid.Must(uuid.NewV7()), f.tenantID, key.Prefix, key.Hash, []string{"superuser"})
	if err == nil {
		t.Fatal("the database accepted a role outside the closed set")
	}
}

func TestEveryGoRoleIsAcceptedByTheDatabaseConstraint(t *testing.T) {
	// The other direction: a role Go knows about but the constraint rejects
	// would be a grant that can never be written.
	f := newFixture(t)

	roles := make([]string, 0, len(auth.Roles()))
	for _, r := range auth.Roles() {
		roles = append(roles, string(r))
	}

	key, err := auth.GenerateKey("dev")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := f.pool.Exec(context.Background(), `
		INSERT INTO api_principals (principal_id, tenant_id, label, key_prefix, key_hash, roles, status)
		VALUES ($1,$2,'all roles',$3,$4,$5,'ACTIVE')`,
		uuid.Must(uuid.NewV7()), f.tenantID, key.Prefix, key.Hash, roles); err != nil {
		t.Fatalf("the database rejected a role the Go set declares: %v", err)
	}
}
