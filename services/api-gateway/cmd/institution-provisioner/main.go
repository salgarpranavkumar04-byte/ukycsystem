// Command institution-provisioner gives each registered institution its own
// environment (Phase 2B, institution nodes). It sweeps institution_runtimes and
// runs every runtime that is not yet SERVICES_READY through the provisioning
// state machine; a step that fails is retried on the next sweep, from where it
// stopped. It is the only process that holds PROVISIONER_ADMIN_DSN.
//
//	institution-provisioner          sweep every PROVISIONER_INTERVAL (default 5s)
//	institution-provisioner -once    one sweep, then exit
//	institution-provisioner -migrate-legacy <institution_id> [-grace 720h]
//	                                  ask uKYC's core to move its PLATFORM_LEGACY records into its node
//
// Environment:
//
//	APP_DSN                 uKYC's control-plane database (institution_runtimes)
//	PROVISIONER_ADMIN_DSN   a PostgreSQL role allowed to create roles and databases
//	INSTITUTIONS_ROOT       where each institution's directory is made
//	INSTITUTION_NODES_PKI   the node CA and uKYC's core client certificate
//	VALKEY_ADDR             optional; with it, each institution gets an ACL user
//	VALKEY_ADMIN_USER, VALKEY_ADMIN_PASSWORD_FILE   optional admin credentials
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/provision"
)

func main() {
	once := flag.Bool("once", false, "one sweep, then exit")
	legacy := flag.String("migrate-legacy", "", "an institution id whose PLATFORM_LEGACY credentials move into its node")
	grace := flag.Duration("grace", 30*24*time.Hour, "how long a moved legacy copy is kept before it is shred-eligible")
	flag.Parse()
	var err error
	if *legacy != "" {
		err = migrateLegacy(*legacy, *grace)
	} else {
		err = run(*once)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "institution-provisioner:", err)
		os.Exit(1)
	}
}

func run(once bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for _, v := range []string{"APP_DSN", "PROVISIONER_ADMIN_DSN", "INSTITUTIONS_ROOT", "INSTITUTION_NODES_PKI"} {
		if os.Getenv(v) == "" {
			return fmt.Errorf("%s is required", v)
		}
	}
	pool, err := pgxpool.New(ctx, os.Getenv("APP_DSN"))
	if err != nil {
		return err
	}
	defer pool.Close()
	if _, err := provision.EnsurePKI(os.Getenv("INSTITUTION_NODES_PKI")); err != nil {
		return err
	}
	p := &provision.Provisioner{ControlPlane: pool, AdminDSN: os.Getenv("PROVISIONER_ADMIN_DSN"),
		Root: os.Getenv("INSTITUTIONS_ROOT"), PKIDir: os.Getenv("INSTITUTION_NODES_PKI"),
		CacheAddr: os.Getenv("VALKEY_ADDR"), CacheAdminUser: os.Getenv("VALKEY_ADMIN_USER")}
	if f := os.Getenv("VALKEY_ADMIN_PASSWORD_FILE"); f != "" {
		pw, err := os.ReadFile(f) //nolint:gosec // an operator-supplied secret file
		if err != nil {
			return err
		}
		p.CacheAdminPassword = strings.TrimSpace(string(pw))
	}
	interval := 5 * time.Second
	if d, err := time.ParseDuration(os.Getenv("PROVISIONER_INTERVAL")); err == nil && d > 0 {
		interval = d
	}
	for {
		sweep(ctx, pool, p)
		if once {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

// migrateLegacy asks for one institution's legacy records to be moved into
// its node. uKYC's core does the move on its sweep: it is the only process
// holding the keys that open them, and this command holds none.
func migrateLegacy(id string, grace time.Duration) error {
	inst, err := uuid.Parse(id)
	if err != nil {
		return err
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, os.Getenv("APP_DSN"))
	if err != nil {
		return err
	}
	defer pool.Close()
	tag, err := pool.Exec(ctx, `UPDATE institution_runtimes SET legacy_migration_requested_at = now(),
		legacy_migration_grace = $2::interval WHERE institution_id = $1`, inst,
		fmt.Sprintf("%d seconds", int64(grace.Seconds())))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%s has no institution runtime", inst)
	}
	fmt.Printf("requested: %s's legacy records move into its node on uKYC's next custody-migration sweep (grace %s)\n",
		inst, grace)
	return nil
}

// sweep provisions every runtime that is not yet up. Nodes are told uKYC's
// presentation_binding key, which signs release authorizations.
func sweep(ctx context.Context, pool *pgxpool.Pool, p *provision.Provisioner) {
	if err := pool.QueryRow(ctx, `SELECT key_id, public_key FROM signing_keys
		WHERE purpose = 'presentation_binding' AND institution_id IS NULL AND state = 'ACTIVE'
		ORDER BY created_at DESC LIMIT 1`).Scan(&p.AuthorizationKeyID, &p.AuthorizationKey); err != nil {
		slog.Warn("no active presentation_binding key yet; nodes will not verify release authorizations", "err", err)
	}
	rows, err := pool.Query(ctx, `SELECT institution_id FROM institution_runtimes
		WHERE state IN ('PROVISIONING','DATABASE_READY','STORAGE_READY','CACHE_READY','KEYS_READY')`)
	if err != nil {
		slog.Error("read runtimes", "err", err)
		return
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		state, err := p.Provision(ctx, id)
		switch {
		case err == nil:
			slog.Info("provisioned", "institution_id", id, "state", state)
		case errors.Is(err, context.Canceled):
			return
		default:
			slog.Info("provisioning paused", "institution_id", id, "state", state, "reason", err)
		}
	}
}
