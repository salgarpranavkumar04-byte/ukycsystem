// Command trustctl is the operator tool for trust material and audit chains.
//
// Two things live here in Phase 1A:
//
//	trustctl keyring init      — generate development key-encryption keys
//	trustctl keyring platform  — generate a development platform signing key
//	trustctl keyring digest    — generate development digest (HMAC) keys
//	trustctl audit verify      — recompute a tenant's audit chain and check its signed checkpoints
//
// Both are deliberately separate from the service binary. Generating keys is not
// something a running gateway should ever do, and verifying an audit chain is
// something an auditor should be able to do without trusting the service that
// wrote it — which is why verify connects as the read-only audit role and
// recomputes every hash from the rows themselves.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "trustctl:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 2 {
		usage()
		return errors.New("a command and a subcommand are required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	switch strings.Join(args[:2], " ") {
	case "keyring init":
		return keyringInit(args[2:])
	case "keyring platform":
		return keyringPlatform(args[2:])
	case "keyring digest":
		return keyringDigest(args[2:])
	case "audit verify":
		return auditVerify(ctx, args[2:])
	default:
		usage()
		return fmt.Errorf("unknown command %q", strings.Join(args[:2], " "))
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  trustctl keyring init --institution <id> [--purpose <p>] [--path <secrets path>]
        Generate a new key-encryption key version. Development only: the local
        keyring refuses to run with ENV=prod.

  trustctl keyring platform --purpose registry_ops [--path <secrets path>]
        Generate a new platform signing key version and print its public key,
        which institutions pin to verify audit checkpoints. Development only.

  trustctl keyring digest [--path <secrets path>]
        Generate a new version of every digest key (event payloads, check
        inputs, lookup indexes). The gateway uses the newest version; lookups
        against data indexed under an earlier one stop matching. Development only.

  trustctl audit verify --tenant <uuid> [--from-seq <n>] [--pin-key <base64url>] [--dsn <dsn>]
        Recompute a tenant's audit hash chain from the stored rows and report
        the first record that does not match. From genesis, also verify every
        signed checkpoint against the pinned registry_ops public key.

Environment:
  SECRETS_PATH   keyring root (default $HOME/.ukyc/secrets)
  ENV            deployment environment (default dev)
  AUDIT_DSN      connection string for audit verify; falls back to APP_DSN,
                 then POSTGRES_DSN
`)
}
