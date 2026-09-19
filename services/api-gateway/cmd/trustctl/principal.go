package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/domain/trust"
)

// principalCreate mints an API key for a tenant — the platform tenant's
// governance principals, typically. The key is printed once; only its hash is
// stored. Development only: a deployment's first governance key is created in
// its own bootstrap ceremony.
func principalCreate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("principal create", flag.ContinueOnError)
	platform := fs.Bool("platform", false, "create the principal in the platform tenant")
	tenant := fs.String("tenant", "", "or in this tenant")
	roles := fs.String("roles", "", "comma-separated roles (governance, onboarding, reviewer, issuer_admin, relier, audit_reader)")
	label := fs.String("label", "", "an operator-facing label; never a person's name")
	dsn := fs.String("dsn", "", "connection string; defaults to APP_DSN, then POSTGRES_DSN")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *platform == (*tenant != "") {
		return errors.New("name exactly one of --platform or --tenant")
	}
	if strings.TrimSpace(*label) == "" || strings.TrimSpace(*roles) == "" {
		return errors.New("--roles and --label are required")
	}
	var names []string
	for _, r := range strings.Split(*roles, ",") {
		role := auth.Role(strings.TrimSpace(r))
		if !role.Valid() {
			return fmt.Errorf("%q is not a role", r)
		}
		names = append(names, string(role))
	}

	pool, err := pgxpool.New(ctx, appDSN(*dsn))
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer pool.Close()
	var tenantID uuid.UUID
	if *platform {
		if tenantID, err = trust.PlatformTenant(ctx, pool); err != nil {
			return err
		}
	} else if tenantID, err = uuid.Parse(*tenant); err != nil {
		return fmt.Errorf("--tenant is not a uuid: %w", err)
	}

	key, err := auth.GenerateKey(keyringEnv())
	if err != nil {
		return err
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO api_principals (principal_id, tenant_id, label, key_prefix, key_hash, roles, status)
		VALUES ($1,$2,$3,$4,$5,$6,'ACTIVE')`, uuid.Must(uuid.NewV7()), tenantID, *label, key.Prefix, key.Hash, names); err != nil {
		return fmt.Errorf("create principal: %w", err)
	}
	fmt.Printf("tenant %s, roles %s\n%s\n", tenantID, strings.Join(names, ","), key.Plaintext)
	fmt.Fprintln(os.Stderr, "\nThe key is shown once and never stored. Keep it in a secret manager, not a file in the repository.")
	return nil
}
