// Command migrate applies uKYC schema migrations.
//
// It is a separate binary from the service because migrations run as the
// migration role, which owns the schema, while the service runs as the runtime
// role, which cannot perform DDL or rewrite append-only history
// (docs/phase-1/11-events-audit-data-model-cache.md §33.2).
//
// The service deliberately does not migrate on start-up: a process that can
// change the schema whenever it restarts is a process that can change the
// schema unintentionally.
//
// Usage:
//
//	migrate up                 apply all pending migrations
//	migrate down               roll everything back (destroys data)
//	migrate steps -n 1         move one migration forward, or back when negative
//	migrate version            print the current version and dirty flag
//	migrate force -version N   set the version without running anything
//
// The connection string comes from MIGRATE_DSN, falling back to POSTGRES_DSN.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"ukyc/services/api-gateway/internal/db"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "migrate: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("expected a command: up, down, steps, version or force")
	}

	cmd, rest := args[0], args[1:]

	fs := flag.NewFlagSet("migrate "+cmd, flag.ContinueOnError)
	steps := fs.Int("n", 0, "number of migrations to apply, negative to roll back")
	version := fs.Int("version", -1, "schema version to force")
	if err := fs.Parse(rest); err != nil {
		return err
	}

	dsn := os.Getenv("MIGRATE_DSN")
	if dsn == "" {
		dsn = os.Getenv("POSTGRES_DSN")
	}
	if dsn == "" {
		return errors.New("set MIGRATE_DSN (preferred) or POSTGRES_DSN")
	}

	m, err := db.NewMigrator(dsn)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := m.Close(); cerr != nil {
			fmt.Fprintf(os.Stderr, "migrate: close: %v\n", cerr)
		}
	}()

	switch cmd {
	case "up":
		return report(m, m.Up())
	case "down":
		return report(m, m.Down())
	case "steps":
		if *steps == 0 {
			return errors.New("steps requires a non-zero -n")
		}
		return report(m, m.Steps(*steps))
	case "version":
		return printVersion(m)
	case "force":
		if *version < 0 {
			return errors.New("force requires -version")
		}
		if err := m.Force(*version); err != nil {
			return err
		}
		return printVersion(m)
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
}

// report treats "already current" as success, since re-running migrations is a
// normal part of starting an environment.
func report(m *db.Migrator, err error) error {
	switch {
	case errors.Is(err, db.ErrNoChange):
		fmt.Println("schema already current")
	case err != nil:
		return err
	}
	return printVersion(m)
}

func printVersion(m *db.Migrator) error {
	v, dirty, err := m.Version()
	if err != nil {
		return err
	}
	if dirty {
		// A dirty schema means a migration failed partway. Resolving it
		// automatically would risk running half-applied DDL twice.
		fmt.Printf("version %d (DIRTY — inspect the schema, then use 'force')\n", v)
		return errors.New("schema is dirty")
	}
	fmt.Printf("version %d\n", v)
	return nil
}
