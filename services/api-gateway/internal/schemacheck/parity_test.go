package schemacheck_test

import (
	"context"
	"os"
	"regexp"
	"sort"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/fsm"

	// Blank imports register each aggregate's state machine with the fsm
	// registry via its init. Add a line here when a new machine lands, or its
	// constraint silently stops being checked.
	_ "ukyc/services/api-gateway/internal/domain/biometricref"
	_ "ukyc/services/api-gateway/internal/domain/consent"
	_ "ukyc/services/api-gateway/internal/domain/credential"
	_ "ukyc/services/api-gateway/internal/domain/holderdevice"
	_ "ukyc/services/api-gateway/internal/domain/identityblock"
	_ "ukyc/services/api-gateway/internal/domain/institution"
	_ "ukyc/services/api-gateway/internal/domain/kycchange"
	_ "ukyc/services/api-gateway/internal/domain/ovd"
	_ "ukyc/services/api-gateway/internal/domain/policy"
	_ "ukyc/services/api-gateway/internal/domain/reliance"
	_ "ukyc/services/api-gateway/internal/domain/scoring"
	_ "ukyc/services/api-gateway/internal/domain/signingkey"
	_ "ukyc/services/api-gateway/internal/domain/transfer"
	_ "ukyc/services/api-gateway/internal/domain/trust"
	_ "ukyc/services/api-gateway/internal/domain/verification"
	_ "ukyc/services/api-gateway/internal/webhook"
)

// literal matches the quoted values inside a CHECK definition. Postgres renders
// an IN list as "col = ANY (ARRAY['A'::text, 'B'::text])", so the values are
// recovered rather than the expression being parsed.
var literal = regexp.MustCompile(`'((?:[^']|'')*)'`)

func connect(t *testing.T) *pgx.Conn {
	t.Helper()

	dsn := os.Getenv("MIGRATE_DSN")
	if dsn == "" {
		dsn = os.Getenv("POSTGRES_DSN")
	}
	if dsn == "" || dsn == "postgres://dummy" {
		t.Skip("Skipping schema parity test: set MIGRATE_DSN or POSTGRES_DSN")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

// TestDatabaseConstraintsMatchTheStateMachines is the check that keeps the two
// definitions of "which states exist" from drifting.
//
// Without it, a state added in Go would be rejected by the database at runtime,
// and a state removed from Go would still be accepted into the column. Both
// failures would surface far from their cause.
func TestDatabaseConstraintsMatchTheStateMachines(t *testing.T) {
	conn := connect(t)
	ctx := context.Background()

	bindings := fsm.Registry()
	if len(bindings) == 0 {
		t.Fatal("no state machines registered; the blank imports above are missing or broken")
	}

	for _, b := range bindings {
		t.Run(b.Aggregate, func(t *testing.T) {
			var def string
			err := conn.QueryRow(ctx,
				`SELECT pg_get_constraintdef(c.oid)
				   FROM pg_constraint c
				   JOIN pg_class t ON t.oid = c.conrelid
				  WHERE t.relname = $1 AND c.conname = $2 AND c.contype = 'c'`,
				b.Table, b.ConstraintName()).Scan(&def)
			if err == pgx.ErrNoRows {
				t.Fatalf("table %s has no CHECK constraint named %s.\n"+
					"Add it in a migration:\n  %s",
					b.Table, b.ConstraintName(), b.ConstraintDDL())
			}
			if err != nil {
				t.Fatalf("read constraint: %v", err)
			}

			inDB := map[string]bool{}
			for _, m := range literal.FindAllStringSubmatch(def, -1) {
				// Postgres doubles embedded quotes; undo that for comparison.
				inDB[regexp.MustCompile(`''`).ReplaceAllString(m[1], "'")] = true
			}

			inGo := map[string]bool{}
			for _, s := range b.States {
				inGo[s] = true
			}

			var missingFromDB, missingFromGo []string
			for s := range inGo {
				if !inDB[s] {
					missingFromDB = append(missingFromDB, s)
				}
			}
			for s := range inDB {
				if !inGo[s] {
					missingFromGo = append(missingFromGo, s)
				}
			}
			sort.Strings(missingFromDB)
			sort.Strings(missingFromGo)

			if len(missingFromDB) > 0 {
				t.Errorf("states declared in Go but rejected by the database: %v\n"+
					"A transition into one of these would fail at runtime. Migration needed:\n  %s",
					missingFromDB, b.ConstraintDDL())
			}
			if len(missingFromGo) > 0 {
				t.Errorf("states accepted by the database but unknown to the machine: %v\n"+
					"The column could hold a value no transition can leave.",
					missingFromGo)
			}
		})
	}
}

// TestEveryRegisteredTableAndColumnExists catches a binding that names a table
// or column that was renamed or never created.
func TestEveryRegisteredTableAndColumnExists(t *testing.T) {
	conn := connect(t)
	ctx := context.Background()

	for _, b := range fsm.Registry() {
		t.Run(b.Aggregate, func(t *testing.T) {
			var dataType string
			err := conn.QueryRow(ctx,
				`SELECT data_type FROM information_schema.columns
				  WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2`,
				b.Table, b.Column).Scan(&dataType)
			if err == pgx.ErrNoRows {
				t.Fatalf("%s is bound to %s.%s, which does not exist", b.Aggregate, b.Table, b.Column)
			}
			if err != nil {
				t.Fatalf("read column: %v", err)
			}
			if dataType != "text" {
				t.Errorf("%s.%s is %s; state columns are text so the CHECK list is the only constraint on their values",
					b.Table, b.Column, dataType)
			}
		})
	}
}

// TestEveryGeneratedConstraintBelongsToARegisteredMachine is the reverse of
// the parity check. A machine that exists in the schema but was never imported
// above would otherwise drop out of every registry-driven suite without a
// single test failing.
func TestEveryGeneratedConstraintBelongsToARegisteredMachine(t *testing.T) {
	conn := connect(t)
	ctx := context.Background()

	registered := map[string]bool{}
	for _, b := range fsm.Registry() {
		registered[b.ConstraintName()] = true
	}

	rows, err := conn.Query(ctx,
		// The generated shape exactly: a CHECK on one text column, named
		// <table>_<column>_known. Other constraints that happen to end in
		// _known, such as a role list on a text[] column, are not machines.
		`SELECT t.relname, c.conname
		   FROM pg_constraint c
		   JOIN pg_class t ON t.oid = c.conrelid
		   JOIN pg_namespace n ON n.oid = t.relnamespace
		   JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = c.conkey[1]
		  WHERE n.nspname = 'public' AND c.contype = 'c'
		    AND cardinality(c.conkey) = 1
		    AND a.atttypid = 'text'::regtype
		    AND c.conname = t.relname || '_' || a.attname || '_known'
		  ORDER BY c.conname`)
	if err != nil {
		t.Fatalf("list constraints: %v", err)
	}
	defer rows.Close()

	seen := 0
	for rows.Next() {
		var table, name string
		if err := rows.Scan(&table, &name); err != nil {
			t.Fatalf("scan: %v", err)
		}
		seen++
		if !registered[name] {
			t.Errorf("%s.%s is a generated state constraint with no registered machine; "+
				"add the aggregate's package to the blank imports in this file", table, name)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate: %v", err)
	}
	if seen == 0 {
		t.Fatal("no generated state constraints found; the query is not matching the naming convention")
	}
}
