//go:build dev

// Command api-gateway-dev is the gateway with the stand-in providers wired in,
// for local development and demonstrations. It exists only under the dev build
// tag, and the stand-ins themselves refuse to start unless ENV=dev.
//
//	api-gateway-dev                       serve, with stand-ins
//	api-gateway-dev seed-standin-issuer   trust the stand-in document issuer
//
// Every finding a stand-in produces is marked STAND_IN, and the provider-class
// gate refuses such evidence outside ENV=dev.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/devwiring"
	"ukyc/services/api-gateway/internal/gateway"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "seed-standin-issuer":
			if err := seedIssuer(); err != nil {
				fmt.Fprintln(os.Stderr, "seed-standin-issuer:", err)
				os.Exit(1)
			}
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown command %q\nusage: api-gateway-dev [seed-standin-issuer]\n", os.Args[1])
			os.Exit(2)
		}
	}
	os.Exit(gateway.Main(devwiring.Extend))
}

// seedIssuer trusts the stand-in document issuer. The runtime role cannot
// write the trust list, so this connects with MIGRATE_DSN.
func seedIssuer() error {
	if os.Getenv("ENV") != "dev" {
		return errors.New("ENV must be dev: the stand-in issuer key is public")
	}
	dsn := os.Getenv("MIGRATE_DSN")
	if dsn == "" {
		return errors.New("MIGRATE_DSN is required: the runtime role cannot write the trust list")
	}
	args, err := devwiring.IssuerArgs()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	tag, err := conn.Exec(ctx, devwiring.SeedIssuerSQL, args...)
	if err != nil {
		return fmt.Errorf("register the stand-in issuer: %w", err)
	}
	if tag.RowsAffected() == 0 {
		fmt.Println("stand-in document issuer already registered")
	} else {
		fmt.Println("registered the stand-in document issuer for ENV=dev")
	}
	return nil
}
