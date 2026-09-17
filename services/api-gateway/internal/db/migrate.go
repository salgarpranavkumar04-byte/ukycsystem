package db

import (
	"errors"
	"fmt"

	"github.com/golang-migrate/migrate/v4"
	// Registers the "postgres" database driver that NewWithSourceInstance
	// resolves from the DSN scheme.
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"

	"ukyc/services/api-gateway/migrations"
)

// Migrator applies schema migrations.
//
// It connects as the migration role, not the runtime role. Those are separate
// identities on purpose: the runtime role cannot perform DDL and cannot rewrite
// append-only history (docs/phase-1/11-events-audit-data-model-cache.md §33.2).
type Migrator struct {
	m *migrate.Migrate
}

// ErrNoChange reports that the schema was already at the requested version.
var ErrNoChange = migrate.ErrNoChange

// NewMigrator opens a migrator against dsn using the embedded migration files.
// Close must be called when finished.
func NewMigrator(dsn string) (*Migrator, error) {
	src, err := iofs.New(migrations.FS, ".")
	if err != nil {
		return nil, fmt.Errorf("db: read embedded migrations: %w", err)
	}

	m, err := migrate.NewWithSourceInstance("iofs", src, dsn)
	if err != nil {
		return nil, fmt.Errorf("db: open migrator: %w", err)
	}
	return &Migrator{m: m}, nil
}

// Up applies every pending migration. It returns ErrNoChange when the schema is
// already current, which callers usually treat as success.
func (mg *Migrator) Up() error {
	if err := mg.m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("db: migrate up: %w", err)
	} else if err != nil {
		return ErrNoChange
	}
	return nil
}

// Down rolls every migration back. This destroys data and exists so the
// pipeline's reversibility is provable in development; production rollback
// restores from backup instead.
func (mg *Migrator) Down() error {
	if err := mg.m.Down(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("db: migrate down: %w", err)
	} else if err != nil {
		return ErrNoChange
	}
	return nil
}

// Steps moves n migrations forward, or backward when n is negative.
func (mg *Migrator) Steps(n int) error {
	if err := mg.m.Steps(n); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("db: migrate %d steps: %w", n, err)
	} else if err != nil {
		return ErrNoChange
	}
	return nil
}

// Version reports the current schema version and whether the last migration
// left the schema dirty. A dirty schema means a migration failed partway and
// needs an operator decision; it is never resolved automatically.
func (mg *Migrator) Version() (version uint, dirty bool, err error) {
	version, dirty, err = mg.m.Version()
	if errors.Is(err, migrate.ErrNilVersion) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("db: read schema version: %w", err)
	}
	return version, dirty, nil
}

// Force sets the recorded version without running anything, to recover from a
// dirty state once an operator has checked the schema by hand.
func (mg *Migrator) Force(version int) error {
	if err := mg.m.Force(version); err != nil {
		return fmt.Errorf("db: force version %d: %w", version, err)
	}
	return nil
}

// Close releases the migrator's own database connection.
func (mg *Migrator) Close() error {
	srcErr, dbErr := mg.m.Close()
	return errors.Join(srcErr, dbErr)
}
