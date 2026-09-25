package db

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// VerifierPool is the pool the platform's own verifier reads the registry
// with: the app's connection settings, but every connection takes on
// ukyc_verifier, which may read the registry, its checkpoints and the
// published status lists and nothing of any institution's (11 §33.2). A query
// there cannot reach an issuer's tables even by mistake.
func VerifierPool(ctx context.Context, from *pgxpool.Pool) (*pgxpool.Pool, error) {
	cfg := from.Config().Copy()
	cfg.MaxConns = 4
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE ukyc_verifier")
		return err
	}
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("db: the verifier's pool: %w", err)
	}
	return p, nil
}
