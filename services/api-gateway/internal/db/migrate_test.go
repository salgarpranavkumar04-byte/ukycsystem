package db

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// migrateDSN is the connection string for the schema-owning role. Tests that
// need DDL use it; tests that check what the runtime role may do use appDSN.
func migrateDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("MIGRATE_DSN")
	if dsn == "" {
		dsn = os.Getenv("POSTGRES_DSN")
	}
	if dsn == "" || dsn == "postgres://dummy" {
		t.Skip("Skipping schema test: set MIGRATE_DSN or POSTGRES_DSN")
	}
	return dsn
}

func appDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		t.Skip("Skipping runtime-role test: set APP_DSN to the ukyc_app connection string")
	}
	return dsn
}

func connect(t *testing.T, dsn string) *pgx.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

func TestMigrationsApplyAndAreIdempotent(t *testing.T) {
	dsn := migrateDSN(t)

	m, err := NewMigrator(dsn)
	if err != nil {
		t.Fatalf("NewMigrator: %v", err)
	}
	defer func() { _ = m.Close() }()

	if err := m.Up(); err != nil && err != ErrNoChange {
		t.Fatalf("Up: %v", err)
	}

	version, dirty, err := m.Version()
	if err != nil {
		t.Fatalf("Version: %v", err)
	}
	if dirty {
		t.Fatal("schema is dirty; a migration failed partway")
	}
	if version < 2 {
		t.Fatalf("schema version = %d, want at least 2 (Phase 1A foundation)", version)
	}

	// Running again must be a no-op rather than an error, because environments
	// re-run migrations on every start.
	m2, err := NewMigrator(dsn)
	if err != nil {
		t.Fatalf("NewMigrator (second): %v", err)
	}
	defer func() { _ = m2.Close() }()
	if err := m2.Up(); err != nil && err != ErrNoChange {
		t.Fatalf("second Up: %v", err)
	}
}

func TestFoundationObjectsExist(t *testing.T) {
	conn := connect(t, migrateDSN(t))
	ctx := context.Background()

	for _, table := range []string{"tenants", "institutions", "api_principals"} {
		var exists bool
		err := conn.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname='public' AND tablename=$1)`,
			table).Scan(&exists)
		if err != nil {
			t.Fatalf("query for table %s: %v", table, err)
		}
		if !exists {
			t.Errorf("table %s is missing", table)
		}
	}

	for _, fn := range []string{"ukyc_set_updated_at", "ukyc_reject_mutation", "ukyc_make_append_only"} {
		var exists bool
		err := conn.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM pg_proc WHERE proname=$1)`, fn).Scan(&exists)
		if err != nil {
			t.Fatalf("query for function %s: %v", fn, err)
		}
		if !exists {
			t.Errorf("function %s is missing", fn)
		}
	}
}

func TestOnlyOnePlatformTenantIsAllowed(t *testing.T) {
	// "The platform" is referenced as a singular owner of the trust registry and
	// routing records, so two platform tenants would make that ambiguous.
	conn := connect(t, migrateDSN(t))
	ctx := context.Background()

	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Make sure one platform tenant exists, without assuming whether it already
	// did: the trust registry creates it on first use, and its audit records
	// refer to it, so it cannot be deleted to start clean.
	if _, err := tx.Exec(ctx, `INSERT INTO tenants (tenant_id, kind, status, display_name)
		VALUES (gen_random_uuid(), 'PLATFORM', 'ACTIVE', 'first')
		ON CONFLICT ((kind)) WHERE kind = 'PLATFORM' DO NOTHING`); err != nil {
		t.Fatalf("ensure a platform tenant: %v", err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO tenants (tenant_id, kind, status, display_name)
		VALUES (gen_random_uuid(), 'PLATFORM', 'ACTIVE', 'second')`)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" || pgErr.ConstraintName != "tenants_single_platform" {
		t.Fatalf("a second PLATFORM tenant: %v, want the tenants_single_platform unique violation", err)
	}
}

func TestUnknownPrincipalRoleIsRejected(t *testing.T) {
	// Roles are a closed set: a typo must fail loudly at write time rather than
	// silently granting nothing.
	conn := connect(t, migrateDSN(t))
	ctx := context.Background()

	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var tenantID string
	err = tx.QueryRow(ctx,
		`INSERT INTO tenants (tenant_id, kind, status, display_name)
		 VALUES (gen_random_uuid(), 'INSTITUTION', 'ACTIVE', 'role check')
		 RETURNING tenant_id`).Scan(&tenantID)
	if err != nil {
		t.Fatalf("insert tenant: %v", err)
	}

	insert := `INSERT INTO api_principals
	           (principal_id, tenant_id, label, key_prefix, key_hash, roles, status)
	           VALUES (gen_random_uuid(), $1, 'l', $2, 'h', $3, 'ACTIVE')`

	if _, err := tx.Exec(ctx, insert, tenantID, "pfx_known", []string{"onboarding", "reviewer"}); err != nil {
		t.Fatalf("known roles should be accepted: %v", err)
	}
	if _, err := tx.Exec(ctx, insert, tenantID, "pfx_unknown", []string{"wizard"}); err == nil {
		t.Fatal("an unknown role was accepted; the CHECK constraint is missing")
	}
}

func TestAppendOnlyHelperBlocksMutationEvenForTheOwner(t *testing.T) {
	// Revoking privileges stops the runtime role; the trigger is the second
	// layer and must fire for the schema owner too.
	conn := connect(t, migrateDSN(t))
	ctx := context.Background()

	const probe = "append_only_probe"
	if _, err := conn.Exec(ctx, `CREATE TABLE `+probe+` (id int PRIMARY KEY, note text)`); err != nil {
		t.Fatalf("create probe table: %v", err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(context.Background(), `DROP TABLE IF EXISTS `+probe)
	})

	if _, err := conn.Exec(ctx, `SELECT ukyc_make_append_only($1)`, probe); err != nil {
		t.Fatalf("ukyc_make_append_only: %v", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO `+probe+` VALUES (1, 'first')`); err != nil {
		t.Fatalf("insert should still be allowed: %v", err)
	}

	for name, stmt := range map[string]string{
		"update":   `UPDATE ` + probe + ` SET note = 'changed'`,
		"delete":   `DELETE FROM ` + probe,
		"truncate": `TRUNCATE ` + probe,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := conn.Exec(ctx, stmt)
			if err == nil {
				t.Fatalf("%s was permitted on an append-only table", name)
			}
			if !strings.Contains(err.Error(), "append-only") {
				t.Fatalf("%s failed for an unexpected reason: %v", name, err)
			}
		})
	}
}

func TestRuntimeRoleCannotDeleteOrPerformDDL(t *testing.T) {
	// The whole point of splitting the roles: the service identity must not be
	// able to rewrite or drop history.
	conn := connect(t, appDSN(t))
	ctx := context.Background()

	if _, err := conn.Exec(ctx, `DELETE FROM tenants WHERE false`); err == nil {
		t.Error("runtime role was allowed to DELETE from tenants")
	}
	if _, err := conn.Exec(ctx, `CREATE TABLE runtime_should_not_create (id int)`); err == nil {
		_, _ = conn.Exec(ctx, `DROP TABLE runtime_should_not_create`)
		t.Error("runtime role was allowed to CREATE TABLE")
	}
	if _, err := conn.Exec(ctx, `DROP TABLE tenants`); err == nil {
		t.Fatal("runtime role was allowed to DROP the tenants table")
	}

	// It must still be able to do its job.
	var n int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM tenants`).Scan(&n); err != nil {
		t.Errorf("runtime role should be able to SELECT: %v", err)
	}
}
