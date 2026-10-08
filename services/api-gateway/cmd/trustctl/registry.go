package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/agentclient"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/outbox"
	"ukyc/services/api-gateway/internal/reconcile"
)

// rootPath is where the offline root lives: never under a deployment's
// SECRETS_PATH, because nothing online may hold it (§21.1).
func rootPath(flagPath string) (string, error) {
	if flagPath != "" {
		return flagPath, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("no --path and no home directory: %w", err)
	}
	return filepath.Join(home, ".ukyc", "root"), nil
}

// rootInit creates a trust_root key and prints what a deployment pins.
func rootInit(args []string) error {
	fs := flag.NewFlagSet("root init", flag.ContinueOnError)
	path := fs.String("path", "", "offline root directory (default $HOME/.ukyc/root); never SECRETS_PATH")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir, err := rootPath(*path)
	if err != nil {
		return err
	}
	if secrets := os.Getenv("SECRETS_PATH"); secrets != "" && strings.HasPrefix(filepath.Clean(dir), filepath.Clean(secrets)) {
		return errors.New("the root must not live under SECRETS_PATH: an online service would hold it")
	}
	provider, err := keyprovider.NewLocalKeyring(dir, keyringEnv(), noAudit{})
	if err != nil {
		return err
	}
	if _, err := provider.GeneratePlatformSigningKey(signing.PurposeTrustRoot); err != nil {
		return err
	}
	root, err := provider.PlatformSigner(signing.PurposeTrustRoot)
	if err != nil {
		return err
	}
	pin := root.KeyID() + "=" + base64.RawURLEncoding.EncodeToString(root.PublicKey())
	fmt.Printf("root key id   %s\npublic key    %s\n\nPin it in every deployment:\n  TRUST_ROOT_PUBKEYS=%s\n",
		root.KeyID(), base64.RawURLEncoding.EncodeToString(root.PublicKey()), pin)
	fmt.Fprintln(os.Stderr, "\nA development root on this machine's disk. A real root is generated and kept offline,\n"+
		"and certifies online keys only in a ceremony; Phase 2 moves the online keys to OpenBao.")
	return nil
}

// rootCertify signs a certification of a platform key with the offline root.
// It needs nothing online: the output is carried to `trustctl registry certify`.
func rootCertify(args []string) error {
	fs := flag.NewFlagSet("root certify", flag.ContinueOnError)
	path := fs.String("path", "", "offline root directory (default $HOME/.ukyc/root)")
	registry := fs.String("registry", os.Getenv("TRUST_REGISTRY_ID"), "registry id (trust domain); defaults to TRUST_REGISTRY_ID")
	purpose := fs.String("purpose", string(signing.PurposeRegistryOps), "registry_ops, trust_log or presentation_binding")
	keyID := fs.String("key-id", "", "the platform key's id, as trustctl keyring platform printed it")
	publicKey := fs.String("public-key", "", "the platform key's base64url public key")
	notBefore := fs.Int64("not-before-seq", 1, "first log position the key may sign")
	validDays := fs.Int("valid-days", 90, "how long the key may make new signatures (§21.1: at most 90 days)")
	revokeFrom := fs.Int64("revoke-from-seq", 0, "withdraw an earlier certification of this key from this log position")
	out := fs.String("out", "", "write the certification here instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyID == "" || *publicKey == "" {
		return errors.New("--key-id and --public-key are required")
	}
	if *validDays < 1 || *validDays > 90 {
		return errors.New("--valid-days is between 1 and 90")
	}
	dir, err := rootPath(*path)
	if err != nil {
		return err
	}
	provider, err := keyprovider.NewLocalKeyring(dir, keyringEnv(), noAudit{})
	if err != nil {
		return err
	}
	root, err := provider.PlatformSigner(signing.PurposeTrustRoot)
	if err != nil {
		return fmt.Errorf("%w (create it with: trustctl root init)", err)
	}
	body, err := trust.SignCertification(root, trust.Certification{
		RegistryID: *registry, CertifiedKeyID: *keyID, Purpose: *purpose, Alg: string(signing.Ed25519),
		PublicKey: *publicKey, NotBeforeSeq: *notBefore, RevokedFromSeq: *revokeFrom,
		NotAfter: time.Now().UTC().Add(time.Duration(*validDays) * 24 * time.Hour).Truncate(time.Second).Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(body, "", "  ")
	if err != nil {
		return err
	}
	if *out == "" {
		fmt.Println(string(encoded))
		return nil
	}
	if err := os.WriteFile(*out, append(encoded, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Printf("wrote %s\n", *out)
	return nil
}

// registryCertify appends a root certification to the registry, signed by the
// deployment's registry_ops key. The first certification of a registry is the
// one that certifies that key itself.
//
// With a trust agent (TRUST_AGENT_URL), the entry is signed in the agent, like
// every other registry signature: signed here with a copy of its key, it would
// be a signature missing from the agent's log, and reconciliation would
// rightly report it.
func registryCertify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("registry certify", flag.ContinueOnError)
	registry := fs.String("registry", os.Getenv("TRUST_REGISTRY_ID"), "registry id; defaults to TRUST_REGISTRY_ID")
	in := fs.String("in", "", "a certification written by trustctl root certify")
	dsn := fs.String("dsn", "", "connection string; defaults to APP_DSN, then POSTGRES_DSN")
	path := fs.String("path", "", "keyring root (digest keys; the registry_ops key without an agent); defaults to SECRETS_PATH")
	agentURL := fs.String("agent-url", os.Getenv("TRUST_AGENT_URL"), "the trust agent; defaults to TRUST_AGENT_URL")
	ca := fs.String("ca", os.Getenv("AGENT_CA"), "CA certificate; defaults to AGENT_CA")
	cert := fs.String("cert", os.Getenv("CORE_TLS_CERT"), "client certificate; defaults to CORE_TLS_CERT")
	key := fs.String("key", os.Getenv("CORE_TLS_KEY"), "client key file; defaults to CORE_TLS_KEY")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" {
		return errors.New("--in is required")
	}
	raw, err := os.ReadFile(*in) //nolint:gosec // an operator-named file
	if err != nil {
		return err
	}
	var body trust.CertificationBody
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		return fmt.Errorf("read the certification: %w", err)
	}
	roots, err := trust.ParseRoots(os.Getenv("TRUST_ROOT_PUBKEYS"))
	if err != nil {
		return fmt.Errorf("%w (set TRUST_ROOT_PUBKEYS to the pinned roots)", err)
	}

	secrets, err := keyringRoot(*path)
	if err != nil {
		return err
	}
	keys, err := keyprovider.NewLocalKeyring(secrets, keyringEnv(), noAudit{})
	if err != nil {
		return err
	}
	var signer trust.Signer
	if *agentURL != "" {
		tlsConfig, err := agent.ClientTLS(*ca, *cert, *key, agent.ServerName("trust"))
		if err != nil {
			return err
		}
		c, err := agentclient.New(*agentURL, tlsConfig, "svc_trustctl")
		if err != nil {
			return err
		}
		if signer, err = c.Signer(ctx, signing.PurposeRegistryOps); err != nil {
			return err
		}
	} else {
		local, err := keys.PlatformSigner(signing.PurposeRegistryOps)
		if err != nil {
			return fmt.Errorf("%w (create it with: trustctl keyring platform --purpose registry_ops, or name the trust agent)", err)
		}
		signer = local
	}
	digests, err := keys.DigestKeyring()
	if err != nil {
		return fmt.Errorf("%w (create them with: trustctl keyring digest)", err)
	}

	pool, err := pgxpool.New(ctx, appDSN(*dsn))
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer pool.Close()
	app, err := applier.New(pool, digests, applier.WithOutbox(outbox.Enqueuer{}))
	if err != nil {
		return err
	}
	platform, err := trust.PlatformTenant(ctx, pool)
	if err != nil {
		return err
	}
	log, err := trust.NewLog(app, pool, signer, roots, *registry, platform, "svc_trustctl")
	if err != nil {
		return err
	}
	entry, err := log.Append(ctx, trust.EntryRootCertification, body)
	if err != nil {
		return err
	}
	fmt.Printf("appended ROOT_CERTIFICATION of %s (%s) at %s entry %d\n", body.CertifiedKeyID, body.Purpose, *registry, entry.LogSeq)
	return nil
}

// registryVerify recomputes a registry from its rows against pinned roots:
// every root certification, every entry's digest, hash, chain and signature,
// and every checkpoint.
func registryVerify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("registry verify", flag.ContinueOnError)
	registry := fs.String("registry", os.Getenv("TRUST_REGISTRY_ID"), "registry id; defaults to TRUST_REGISTRY_ID")
	pin := fs.String("pin-root", os.Getenv("TRUST_ROOT_PUBKEYS"), "pinned roots, key-id=base64url[,...]; defaults to TRUST_ROOT_PUBKEYS")
	dsn := fs.String("dsn", "", "connection string; defaults to AUDIT_DSN, APP_DSN, then POSTGRES_DSN")
	if err := fs.Parse(args); err != nil {
		return err
	}
	roots, err := trust.ParseRoots(*pin)
	if err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, resolveDSN(*dsn))
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer pool.Close()

	entries, err := trust.Entries(ctx, pool, *registry, 1, 0)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return fmt.Errorf("registry %q has no entries", *registry)
	}
	keys, err := trust.KeysFromLog(*registry, entries, roots)
	if err == nil {
		err = trust.VerifyEntries(*registry, trust.Genesis(), entries, keys)
	}
	if err != nil {
		fmt.Printf("FAILED  registry %s, %d entries\n", *registry, len(entries))
		return err
	}
	fmt.Printf("OK      registry %s, %d entries verified, head %s\n", *registry, len(entries),
		base64.RawURLEncoding.EncodeToString(entries[len(entries)-1].EntryHash))
	fmt.Printf("OK      platform keys certified by the pinned roots: %s\n", strings.Join(keys.KeyIDs(), ", "))

	for seq := int64(1); ; seq++ {
		cp, err := trust.LoadCheckpoint(ctx, pool, *registry, seq)
		if err != nil {
			break
		}
		if err := trust.VerifyCheckpoint(cp, entries, keys); err != nil {
			fmt.Printf("FAILED  checkpoint %d\n", cp.Seq)
			return err
		}
		fmt.Printf("OK      checkpoint %d covers entry %d, signed by %s\n", cp.Seq, cp.TreeSize, cp.SignerKeyID)
	}
	return nil
}

// appDSN is the connection for commands that write as the service.
func appDSN(flagDSN string) string {
	for _, v := range []string{flagDSN, os.Getenv("APP_DSN"), os.Getenv("POSTGRES_DSN")} {
		if v != "" {
			return v
		}
	}
	return ""
}

// registryReconcile compares a signing agent's log with the registry
// (T-SIG-15). Without --institution it reconciles a trust agent against the
// entries and checkpoints its keys signed; with it, an institution's own agent
// against what the registry records in the institution's name — the §21.4
// monitoring rule. Critical findings make it exit non-zero, for a daily job.
func registryReconcile(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("registry reconcile", flag.ContinueOnError)
	registry := fs.String("registry", os.Getenv("TRUST_REGISTRY_ID"), "registry id; defaults to TRUST_REGISTRY_ID")
	dsn := fs.String("dsn", "", "connection string; defaults to AUDIT_DSN, APP_DSN, then POSTGRES_DSN")
	institution := fs.String("institution", "", "reconcile this institution's own agent (the §21.4 monitoring rule)")
	logFile := fs.String("signing-log", "", "the agent's signing-log file, read directly on the agent's host")
	agentURL := fs.String("agent-url", "", "or the agent itself, over mTLS")
	agentName := fs.String("agent-name", "trust", "the agent's certificate name (trustctl pki dev --agents)")
	ca := fs.String("ca", os.Getenv("AGENT_CA"), "CA certificate; defaults to AGENT_CA")
	cert := fs.String("cert", os.Getenv("CORE_TLS_CERT"), "client certificate; defaults to CORE_TLS_CERT")
	key := fs.String("key", os.Getenv("CORE_TLS_KEY"), "client key file; defaults to CORE_TLS_KEY")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*logFile == "") == (*agentURL == "") {
		return errors.New("name the agent's log: --signing-log <file> or --agent-url <url>")
	}
	pool, err := pgxpool.New(ctx, resolveDSN(*dsn))
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer pool.Close()

	// The registry first, then the log: everything the registry holds was
	// logged before its signature was released.
	entries, err := trust.Entries(ctx, pool, *registry, 1, 0)
	if err != nil {
		return err
	}
	checkpoints, err := trust.Checkpoints(ctx, pool, *registry)
	if err != nil {
		return err
	}
	receipts, err := trust.StoredReceipts(ctx, pool, *registry)
	if err != nil {
		return err
	}
	readAt := time.Now()
	var records []agent.LogRecord
	if *logFile != "" {
		if records, err = agent.ReadSigningLog(*logFile); err == nil {
			err = agent.VerifySigningLog(records)
		}
	} else {
		var tlsConfig *tls.Config
		if tlsConfig, err = agent.ClientTLS(*ca, *cert, *key, agent.ServerName(*agentName)); err != nil {
			return err
		}
		var c *agentclient.Client
		if c, err = agentclient.New(*agentURL, tlsConfig, "svc_trustctl"); err != nil {
			return err
		}
		records, err = c.SigningLog(ctx)
	}
	if err != nil {
		return fmt.Errorf("read the signing log: %w", err)
	}
	snapshot := reconcile.Snapshot{Entries: entries, Checkpoints: checkpoints, Receipts: receipts, RegistryReadAt: readAt,
		Log: records, Settle: reconcile.DefaultSettle}
	var report reconcile.Report
	if *institution == "" {
		report = reconcile.TrustAgent(snapshot)
	} else {
		// The bank's own record of signatures its failed issuances left, so a
		// known orphan is not reported as an unexplained signature.
		rows, err := pool.Query(ctx, `
			SELECT orphan_signature_digest FROM issuance_jobs
			 WHERE institution_id::text = $1 AND orphan_signature_digest IS NOT NULL`, *institution)
		if err != nil {
			return fmt.Errorf("read orphan signatures: %w", err)
		}
		for rows.Next() {
			var d []byte
			if err := rows.Scan(&d); err != nil {
				rows.Close()
				return err
			}
			snapshot.Orphans = append(snapshot.Orphans, base64.RawURLEncoding.EncodeToString(d))
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if report, err = reconcile.Institution(snapshot, *institution); err != nil {
			return err
		}
	}
	for _, f := range report.Findings {
		fmt.Printf("%-8s %-28s log_seq %-6d agent line %-6d key %s\n         %s\n",
			f.Severity, f.Kind, f.LogSeq, f.AgentCounter, f.KeyID, f.Detail)
	}
	fmt.Printf("compared %d signatures and log lines; %d findings, %d critical\n",
		report.Compared, len(report.Findings), len(report.Critical()))
	if n := len(report.Critical()); n > 0 {
		return fmt.Errorf("%d critical findings: follow the Key Compromise Procedure (06)", n)
	}
	return nil
}
