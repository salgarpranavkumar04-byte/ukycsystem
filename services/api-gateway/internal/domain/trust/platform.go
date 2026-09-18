package trust

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PlatformTenant returns the deployment's single platform tenant, creating it
// on first use. It owns the trust registry and routing records and holds no
// customer data; the registry's own actions are on its audit chain.
func PlatformTenant(ctx context.Context, pool *pgxpool.Pool) (uuid.UUID, error) {
	if _, err := pool.Exec(ctx, `
		INSERT INTO tenants (tenant_id, kind, status, display_name)
		VALUES ($1, 'PLATFORM', 'ACTIVE', 'uKYC platform')
		ON CONFLICT ((kind)) WHERE kind = 'PLATFORM' DO NOTHING`, uuid.Must(uuid.NewV7())); err != nil {
		return uuid.Nil, fmt.Errorf("trust: ensure the platform tenant: %w", err)
	}
	var id uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT tenant_id FROM tenants WHERE kind = 'PLATFORM'`).Scan(&id); err != nil {
		return uuid.Nil, fmt.Errorf("trust: read the platform tenant: %w", err)
	}
	return id, nil
}
