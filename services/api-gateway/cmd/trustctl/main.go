// Command trustctl is the operator tool for trust material and audit chains.
//
// Two things live here in Phase 1A:
//
//	trustctl keyring init      — generate development key-encryption keys
//	trustctl keyring platform  — generate a development platform signing key
//	trustctl keyring digest    — generate development digest (HMAC) keys
//	trustctl root init         — create the offline trust root (development)
//	trustctl root certify      — certify a platform key with the root
//	trustctl registry certify  — append a root certification to the registry
//	trustctl registry verify   — verify the registry against pinned roots
//	trustctl registry reconcile — compare a signing agent's log with the registry
//	trustctl audit verify      — recompute a tenant's audit chain and check its signed checkpoints
//	trustctl credential verify — a relying party's verifier, from the registry's API alone
//	trustctl delivery verify   — what a relying party checks in what it receives
//	trustctl update verify     — the same, for a successor collected under the
//	                             holder's standing permission (no presentation)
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
	case "pki dev":
		return pkiDev(args[2:])
	case "agent keygen":
		return agentKeygen(args[2:])
	case "agent bao-keygen":
		return agentBaoKeygen(args[2:])
	case "agent disable-key":
		return agentDisableKey(args[2:])
	case "agent prove-admin":
		return agentProveAdmin(ctx, args[2:])
	case "approval keygen":
		return approvalKeygen(args[2:])
	case "approval mint":
		return approvalMint(args[2:])
	case "key register":
		return keyRegister(ctx, args[2:])
	case "key revoke":
		return keyRevoke(ctx, args[2:])
	case "institution suspend":
		return institutionSuspend(ctx, args[2:])
	case "root init":
		return rootInit(args[2:])
	case "root certify":
		return rootCertify(args[2:])
	case "registry certify":
		return registryCertify(ctx, args[2:])
	case "registry verify":
		return registryVerify(ctx, args[2:])
	case "registry reconcile":
		return registryReconcile(ctx, args[2:])
	case "principal create":
		return principalCreate(ctx, args[2:])
	case "audit verify":
		return auditVerify(ctx, args[2:])
	case "credential verify":
		return credentialVerify(ctx, args[2:])
	case "update verify":
		return updateVerify(ctx, args[2:])
	case "delivery verify":
		return deliveryVerify(ctx, args[2:])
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

  trustctl pki dev --out <dir> [--agents trust,bank-a,...] [--days <n>]
        Write a development CA and mTLS certificates for the core and each
        signing agent.

  trustctl agent keygen --name <keyring name> [--purposes <list>] [--path <agent keyring>]
  trustctl agent bao-keygen --name <keyring name | platform> [--purposes <list>] [--rotate]   (AGENT_BAO_ADDR, AGENT_BAO_TOKEN)
        Create an institution agent's keys (institution_admin, credential_signing,
        status_signing) in the agent's own keyring, never the core's. Run again
        for a purpose to add its next version, for a rotation.

  trustctl agent disable-key --name <keyring name> --purpose <p> --version <n> [--path <agent keyring>]
        Withdraw one key version from the agent at once (a suspected
        compromise); the agent drops it at its next reload (SIGHUP, or within
        AGENT_RELOAD_INTERVAL). Declaring the compromise in the registry is a
        separate step.

  trustctl agent prove-admin --agent-url <url> --agent-name <n> --institution <id> --admin-key-id <id> --nonce <nonce>
        Have the institution's agent sign its admin key's proof of possession
        over the registration nonce; prints the signature governance submits.

  trustctl approval keygen --institution <id> --out <institution-controlled dir>
        Write the institution's approval keypair. The private half stays with
        the institution and never reaches an agent; the agent is given only the
        public key, as AGENT_APPROVAL_KEY.

  trustctl approval mint --key <approval.key> --institution <id> --requested-by <principal>
                         --max <n> [--purpose <p>] [--environment <env>] [--hours <h>] [--id <id>]
        Sign one approval: a scope, a window and a budget. The agent refuses a
        signing request this does not cover, rather than reconciling it later.

  trustctl key register --gateway <url> --agent-url <url> --agent-name <n> --institution <id>
                        --admin-key-id <id> --key-id <id> [--previous <id>] [--valid-days <n>]
        Register one of the institution's keys: a registry nonce, then the
        proof of possession, the admin co-signature and — with --previous, a
        rotation — the continuity signature, all made in the institution's
        agent. A new institution_admin key names the current one as --previous;
        its co-signature is the consent. The API key is read from UKYC_API_KEY.

  trustctl key revoke --gateway <url> --agent-url <url> --agent-name <n> --institution <id>
                      --admin-key-id <id> --key-id <id> --reason <r> [--compromised-since <seq>]
        Revoke one of the institution's keys, co-signed by its admin key in
        the agent. The API key is read from UKYC_API_KEY.

  trustctl institution suspend --gateway <url> --agent-url <url> --agent-name <n> --institution <id> --reason <code>
        Suspend the institution itself: the request names its latest registry
        position and is co-signed by its admin key in the agent. Governance
        reinstates. The API key is read from UKYC_API_KEY.

  trustctl root init [--path <offline root dir>]
        Create an offline trust_root key (default $HOME/.ukyc/root, never under
        SECRETS_PATH) and print the TRUST_ROOT_PUBKEYS line deployments pin.

  trustctl root certify --registry <id> --purpose registry_ops --key-id <id> --public-key <b64url>
        [--not-before-seq <n>] [--valid-days <1-90>] [--revoke-from-seq <n>] [--out <file>]
        Sign a certification of a platform key with the offline root. Needs
        nothing online; the output is appended with trustctl registry certify.

  trustctl registry certify --registry <id> --in <certification file> [--agent-url <url>]
        Append a root certification to the registry, signed by this deployment's
        registry_ops key — in the trust agent when TRUST_AGENT_URL (or
        --agent-url) is set. A new registry's first entry certifies that key.

  trustctl registry verify --registry <id> [--pin-root <key-id=b64url,...>] [--dsn <dsn>]
        Recompute the registry from its rows against the pinned roots: every
        certification, digest, hash, signature and checkpoint.

  trustctl registry reconcile --registry <id> (--signing-log <file> | --agent-url <url> [--agent-name <n>])
                              [--institution <id>] [--dsn <dsn>]
        Compare a signing agent's log with the registry (T-SIG-15). Without
        --institution: the trust agent against every registry entry and
        checkpoint signature. With it: an institution's own agent against every
        key registered, activated or revoked in its name (§21.4). Exits non-zero
        on a critical finding.

  trustctl principal create (--platform | --tenant <uuid>) --roles <r1,r2> --label <label>
        Mint an API key (printed once; only its hash is stored). --platform with
        governance creates the principals that run the trust registry.

  trustctl audit verify --tenant <uuid> [--from-seq <n>] [--pin-key <base64url>] [--dsn <dsn>]
        Recompute a tenant's audit hash chain from the stored rows and report
        the first record that does not match. From genesis, also verify every
        signed checkpoint against the pinned registry_ops public key.

  trustctl credential verify --gateway <url> --credential <file> [--registry <id>] [--roots <pins>] [--env <env>] [--state <file>]
        A relying party's verifier, from the registry's API alone (UKYC_API_KEY
        of any tenant): verify the registry against the pinned roots, then the
        credential (V1–V10), its status list and its validity, and print the
        verdict as JSON. --state keeps the last accepted checkpoint and list
        versions between runs, so a rollback since the last run is refused.

  trustctl delivery verify --gateway <url> --in <file> --audience <institution id> [--registry <id>] [--roots <pins>] [--env <env>]
  trustctl update verify --gateway <url> --in <file> [--holds <credential id>] [--at <lineage position>] [--registry <id>] [--roots <pins>] [--env <env>]
        What a relying party checks in a delivery it retrieved (UKYC_API_KEY of
        any tenant): the issuer's signature and receipt against the registry,
        the presentation receipt's signature under a certified
        presentation_binding key and that it names this institution and this
        presentation, and that every claim opens the issuer's own commitment.

Environment:
  SECRETS_PATH   keyring root (default $HOME/.ukyc/secrets)
  ENV            deployment environment (default dev)
  TRUST_REGISTRY_ID   the deployment's registry id (trust domain)
  TRUST_ROOT_PUBKEYS  pinned roots, key-id=base64url[,...]
  AUDIT_DSN      connection string for audit verify; falls back to APP_DSN,
                 then POSTGRES_DSN
`)
}
