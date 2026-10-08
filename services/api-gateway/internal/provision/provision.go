// Package provision gives a registered institution its own environment (Phase
// 2B, institution nodes): its own PostgreSQL database and role, storage, cache
// namespace, key, mTLS identity and node configuration.
//
// Provisioning is a resumable state machine over institution_runtimes. Every
// step is idempotent and records the state it reached, so a failure part-way
// is retried from where it stopped. The control plane records where things
// are — never a secret: database, cache and app credentials are written to
// files under the institution's own directory, which only its node reads.
//
// This is the prototype's provisioner: one PostgreSQL server, one Valkey and
// one machine, with each institution separated by roles, ACLs, keys and
// directories. Production swaps each step's mechanism (managed database,
// bucket, KMS, deployment) behind the same states.
package provision

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/redis/go-redis/v9"

	"ukyc/services/api-gateway/internal/institutionnode"
)

// Runtime states.
const (
	StateProvisioning   = "PROVISIONING"
	StateDatabaseReady  = "DATABASE_READY"
	StateStorageReady   = "STORAGE_READY"
	StateCacheReady     = "CACHE_READY"
	StateKeysReady      = "KEYS_READY"
	StateServicesReady  = "SERVICES_READY"
	StateFailed         = "FAILED"
	StateActive         = "ACTIVE"
	StateSuspended      = "SUSPENDED"
	StateDecommissioned = "DECOMMISSIONED"
)

// DB is the control plane's database.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Provisioner provisions institution environments.
type Provisioner struct {
	// ControlPlane is uKYC's database: it reads and advances
	// institution_runtimes, and holds no institution credential.
	ControlPlane DB
	// AdminDSN is a PostgreSQL role allowed to create roles and databases.
	// Only the provisioner holds it.
	AdminDSN string
	// Root is where each institution's directory is made (mock-institutions).
	Root string
	// PKIDir holds the node CA and uKYC's core client certificate.
	PKIDir string
	// CacheAddr and CacheAdmin reach Valkey with a user allowed ACL SETUSER.
	CacheAddr          string
	CacheAdminUser     string
	CacheAdminPassword string
	// AuthorizationKeyID and AuthorizationKey are uKYC's presentation_binding
	// key, written into each node's config so its release code can check
	// uKYC's authorizations.
	AuthorizationKeyID string
	AuthorizationKey   []byte
}

// Runtime is a control-plane runtime row.
type Runtime struct {
	InstitutionID uuid.UUID
	NodeID        string
	Slug          string
	State         string
	Endpoint      string
}

var slugUnsafe = regexp.MustCompile(`[^a-z0-9]+`)

// Slug is an institution's directory and database name, from its display name.
func Slug(displayName string) string {
	s := strings.Trim(slugUnsafe.ReplaceAllString(strings.ToLower(displayName), "_"), "_")
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		s = "inst_" + s
	}
	if len(s) > 24 {
		s = s[:24]
	}
	return strings.TrimRight(s, "_")
}

// Register creates an institution's runtime row in PROVISIONING. It is called
// in the unit that registers the institution; registering twice is the same
// answer.
func Register(ctx context.Context, tx interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}, institutionID, tenantID uuid.UUID, displayName string) error {
	slug := Slug(displayName) + "_" + hex.EncodeToString(institutionID[12:14])
	_, err := tx.Exec(ctx, `
		INSERT INTO institution_runtimes (institution_id, tenant_id, node_id, slug, state)
		VALUES ($1, $2, $3, $4, 'PROVISIONING') ON CONFLICT (institution_id) DO NOTHING`,
		institutionID, tenantID, "node-"+strings.ReplaceAll(slug, "_", "-"), slug)
	return err
}

// Load reads a runtime.
func Load(ctx context.Context, db DB, institutionID uuid.UUID) (Runtime, error) {
	r := Runtime{InstitutionID: institutionID}
	var endpoint *string
	err := db.QueryRow(ctx, `SELECT node_id, slug, state, node_endpoint FROM institution_runtimes WHERE institution_id = $1`,
		institutionID).Scan(&r.NodeID, &r.Slug, &r.State, &endpoint)
	if endpoint != nil {
		r.Endpoint = *endpoint
	}
	return r, err
}

// Ready reports whether an institution's node is up: the gate governance
// checks before an institution becomes ACTIVE.
func Ready(state string) bool { return state == StateServicesReady || state == StateActive }

func (p *Provisioner) dir(r Runtime, parts ...string) string {
	return filepath.Join(append([]string{p.Root, r.Slug}, parts...)...)
}

func (p *Provisioner) advance(ctx context.Context, r Runtime, state string, cols map[string]any) error {
	set, args := "state = $2, last_error = NULL", []any{r.InstitutionID, state}
	for col, v := range cols {
		args = append(args, v)
		set += fmt.Sprintf(", %s = $%d", col, len(args))
	}
	_, err := p.ControlPlane.Exec(ctx, "UPDATE institution_runtimes SET "+set+" WHERE institution_id = $1", args...)
	return err
}

func (p *Provisioner) failed(ctx context.Context, r Runtime, step string, cause error) error {
	_, _ = p.ControlPlane.Exec(ctx, `UPDATE institution_runtimes SET last_error = $2 WHERE institution_id = $1`,
		r.InstitutionID, step+": "+cause.Error())
	return fmt.Errorf("provision %s: %s: %w", r.Slug, step, cause)
}

// Provision runs every step the runtime has not reached, in order, and
// returns the state it got to. A node that is not running yet stops it at
// KEYS_READY; run it again once the node is up.
func (p *Provisioner) Provision(ctx context.Context, institutionID uuid.UUID) (string, error) {
	r, err := Load(ctx, p.ControlPlane, institutionID)
	if err != nil {
		return "", fmt.Errorf("provision: no runtime for %s: %w", institutionID, err)
	}
	steps := []struct {
		from, to string
		run      func(context.Context, Runtime) (map[string]any, error)
	}{
		{StateProvisioning, StateDatabaseReady, p.database},
		{StateDatabaseReady, StateStorageReady, p.storage},
		{StateStorageReady, StateCacheReady, p.cache},
		{StateCacheReady, StateKeysReady, p.keys},
		{StateKeysReady, StateServicesReady, p.services},
	}
	for _, s := range steps {
		if r.State != s.from {
			continue
		}
		cols, err := s.run(ctx, r)
		if err != nil {
			return r.State, p.failed(ctx, r, s.to, err)
		}
		if err := p.advance(ctx, r, s.to, cols); err != nil {
			return r.State, err
		}
		r.State = s.to
	}
	return r.State, nil
}

func secret() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func writeSecret(path, value string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	_ = os.Remove(path)
	return os.WriteFile(path, []byte(value), 0o600)
}

func ident(s string) string { return pgx.Identifier{s}.Sanitize() }

// database makes the institution's own role and database. The database is
// owned by that role and no one else may connect to it — not uKYC's runtime
// role, not another institution's.
func (p *Provisioner) database(ctx context.Context, r Runtime) (map[string]any, error) {
	admin, err := pgx.Connect(ctx, p.AdminDSN)
	if err != nil {
		return nil, err
	}
	defer func() { _ = admin.Close(context.Background()) }()
	name := "ukyc_inst_" + r.Slug
	pw := secret()
	var exists bool
	if err := admin.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, name).Scan(&exists); err != nil {
		return nil, err
	}
	verb := "CREATE"
	if exists {
		verb = "ALTER"
	}
	// The password is a parameter-free literal here because DDL takes none;
	// it is generated, base64url, and never logged.
	if _, err := admin.Exec(ctx, fmt.Sprintf(`%s ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '%s'`,
		verb, ident(name), pw)); err != nil {
		return nil, err
	}
	if err := admin.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)`, name).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		if _, err := admin.Exec(ctx, fmt.Sprintf(`CREATE DATABASE %s OWNER %s`, ident(name), ident(name))); err != nil {
			return nil, err
		}
	}
	if _, err := admin.Exec(ctx, fmt.Sprintf(`REVOKE ALL ON DATABASE %s FROM PUBLIC`, ident(name))); err != nil {
		return nil, err
	}
	u, err := url.Parse(p.AdminDSN)
	if err != nil {
		return nil, err
	}
	u.User = url.UserPassword(name, pw)
	u.Path = "/" + name
	dsnFile := p.dir(r, "secrets", "database.dsn")
	if err := writeSecret(dsnFile, u.String()); err != nil {
		return nil, err
	}
	if err := institutionnode.Migrate(u.String()); err != nil {
		return nil, err
	}
	return map[string]any{"db_ref": "file:" + dsnFile}, nil
}

func (p *Provisioner) storage(_ context.Context, r Runtime) (map[string]any, error) {
	path := p.dir(r, "storage")
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, err
	}
	return map[string]any{"storage_ref": "file:" + path}, nil
}

// cache makes a Valkey user that can touch only the institution's own keys
// and channels.
func (p *Provisioner) cache(ctx context.Context, r Runtime) (map[string]any, error) {
	ns := r.Slug + ":"
	if p.CacheAddr == "" {
		return map[string]any{"cache_namespace": ns}, nil
	}
	c := redis.NewClient(&redis.Options{Addr: p.CacheAddr, Username: p.CacheAdminUser, Password: p.CacheAdminPassword})
	defer func() { _ = c.Close() }()
	pw := secret()
	if err := c.Do(ctx, "ACL", "SETUSER", "inst_"+r.Slug, "reset", "on", ">"+pw, "~"+ns+"*", "&"+ns+"*",
		"+@all", "-@admin", "-@dangerous").Err(); err != nil {
		return nil, err
	}
	if err := writeSecret(p.dir(r, "secrets", "cache.password"), pw); err != nil {
		return nil, err
	}
	return map[string]any{"cache_namespace": ns}, nil
}

// keys makes the node's own data key and app token. The key never leaves the
// institution's directory.
func (p *Provisioner) keys(_ context.Context, r Runtime) (map[string]any, error) {
	keyFile := p.dir(r, "keys", "node.key")
	if _, err := os.Stat(keyFile); errors.Is(err, os.ErrNotExist) {
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(keyFile, k, 0o400); err != nil {
			return nil, err
		}
	}
	tokenFile := p.dir(r, "secrets", "app.token")
	if _, err := os.Stat(tokenFile); errors.Is(err, os.ErrNotExist) {
		if err := writeSecret(tokenFile, secret()); err != nil {
			return nil, err
		}
	}
	return map[string]any{"key_namespace": "file:" + filepath.Dir(keyFile)}, nil
}

// services issues the node's mTLS identity, writes its configuration, and
// checks it answers over mTLS. A node that is not yet running leaves the
// runtime at KEYS_READY with the reason recorded.
func (p *Provisioner) services(ctx context.Context, r Runtime) (map[string]any, error) {
	ca, err := EnsurePKI(p.PKIDir)
	if err != nil {
		return nil, err
	}
	cfgPath := p.dir(r, "config.json")
	cfg, err := institutionnode.LoadConfig(cfgPath)
	if err != nil {
		inst, _ := uuid.Parse(r.InstitutionID.String())
		cfg = institutionnode.Config{
			InstitutionID: inst, NodeID: r.NodeID, Slug: r.Slug,
			DatabaseDSNFile: p.dir(r, "secrets", "database.dsn"), StoragePath: p.dir(r, "storage"),
			KeyFile: p.dir(r, "keys", "node.key"), AppTokenFile: p.dir(r, "secrets", "app.token"),
			TLSCert: p.dir(r, "tls", "node.pem"), TLSKey: p.dir(r, "tls", "node.key"),
			ClientCA:   filepath.Join(p.PKIDir, "ca.pem"),
			ListenData: freePort(), ListenApp: freePort(),
			AuthorizationKeyID: p.AuthorizationKeyID, AuthorizationKey: base64.RawURLEncoding.EncodeToString(p.AuthorizationKey),
		}
		if p.CacheAddr != "" {
			cfg.CacheAddr, cfg.CacheUser = p.CacheAddr, "inst_"+r.Slug
			cfg.CachePasswordFile, cfg.CacheNamespace = p.dir(r, "secrets", "cache.password"), r.Slug+":"
		}
	}
	if err := os.MkdirAll(p.dir(r, "tls"), 0o700); err != nil {
		return nil, err
	}
	fingerprint, err := ca.IssueNode(p.dir(r, "tls"), r.NodeID)
	if err != nil {
		return nil, err
	}
	raw, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		return nil, err
	}
	endpoint := "https://" + cfg.ListenData
	if _, err := p.ControlPlane.Exec(ctx, `UPDATE institution_runtimes SET node_endpoint = $2, node_cert_fingerprint = $3
		WHERE institution_id = $1`, r.InstitutionID, endpoint, fingerprint); err != nil {
		return nil, err
	}
	if err := Health(ctx, p.PKIDir, endpoint); err != nil {
		return nil, fmt.Errorf("the node is not answering yet (start it with config %s): %w", cfgPath, err)
	}
	return nil, nil
}

// Health checks a node over mTLS, as uKYC's core.
func Health(ctx context.Context, pkiDir, endpoint string) error {
	client, err := CoreClient(pkiDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/healthz", nil)
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("health %d", res.StatusCode)
	}
	return nil
}

// CoreClient is uKYC's core's mTLS client for institution nodes.
func CoreClient(pkiDir string) (*http.Client, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(pkiDir, "core.pem"), filepath.Join(pkiDir, "core.key"))
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(filepath.Join(pkiDir, "ca.pem")) //nolint:gosec // the provisioner's PKI
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{cert}, RootCAs: pool, MinVersion: tls.VersionTLS13}}}, nil
}

func freePort() string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "127.0.0.1:0"
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}
