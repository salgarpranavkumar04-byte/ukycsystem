// Package institutionnode is one institution's own environment (Phase 2B).
//
// The same code runs once per institution — Apex Bank, Nova Finance — each
// with its own configuration: its own PostgreSQL database and role, its own
// storage directory, its own cache user and key prefix, its own encryption
// key, and its own mTLS identity. A node holds its institution's customers and
// KYC data; uKYC's control plane reaches it only through the node's data-plane
// API, over mTLS, and never holds its database credentials.
package institutionnode

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres" // the migrate driver the gateway uses
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"ukyc/services/api-gateway/internal/crypto/envelope"
	"ukyc/services/api-gateway/internal/institution"
	"ukyc/services/api-gateway/internal/institutionnode/migrations"
)

// Config is one node's configuration, written by the provisioner. Every
// secret is a path to a file only this node's process reads.
type Config struct {
	InstitutionID uuid.UUID `json:"institution_id"`
	NodeID        string    `json:"node_id"`
	Slug          string    `json:"slug"`
	// DatabaseDSNFile holds the DSN of this institution's own database, with
	// its own role.
	DatabaseDSNFile string `json:"database_dsn_file"`
	StoragePath     string `json:"storage_path"`
	// CacheAddr, CacheUser and CachePasswordFile reach the node's cache
	// namespace, CacheNamespace ("apex:"); the ACL user can touch nothing
	// else.
	CacheAddr         string `json:"cache_addr"`
	CacheUser         string `json:"cache_user"`
	CachePasswordFile string `json:"cache_password_file"`
	CacheNamespace    string `json:"cache_namespace"`
	// KeyFile is the node's own data key; nothing else holds it.
	KeyFile string `json:"key_file"`
	// TLS: the node's server identity, and the CA whose client certificate
	// (uKYC's core) the data plane accepts.
	TLSCert  string `json:"tls_cert"`
	TLSKey   string `json:"tls_key"`
	ClientCA string `json:"client_ca"`
	// ListenData is the mTLS data-plane address; ListenApp the institution's
	// own app API, authenticated by AppTokenFile.
	ListenData   string `json:"listen_data"`
	ListenApp    string `json:"listen_app"`
	AppTokenFile string `json:"app_token_file"`
	// AuthorizationKeyID and AuthorizationKey are uKYC's presentation_binding
	// key, which release authorizations must be signed by.
	AuthorizationKeyID string `json:"authorization_key_id"`
	AuthorizationKey   string `json:"authorization_key"`
}

// LoadConfig reads a node's configuration.
func LoadConfig(path string) (Config, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the operator names the config
	if err != nil {
		return Config{}, fmt.Errorf("institutionnode: read config: %w", err)
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return Config{}, fmt.Errorf("institutionnode: parse config: %w", err)
	}
	if c.InstitutionID == uuid.Nil || c.NodeID == "" || c.DatabaseDSNFile == "" || c.StoragePath == "" || c.KeyFile == "" {
		return Config{}, errors.New("institutionnode: a config names its institution, node, database, storage and key")
	}
	return c, nil
}

func readSecret(path string) (string, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // secret files the provisioner wrote for this node
	if err != nil {
		return "", fmt.Errorf("institutionnode: read secret: %w", err)
	}
	return strings.TrimSpace(string(raw)), nil
}

// Node is one running institution environment.
type Node struct {
	cfg   Config
	db    *pgxpool.Pool
	key   []byte
	cache *redis.Client
}

// Open connects a node to its own database, key and cache, and brings its
// schema current.
func Open(ctx context.Context, cfg Config) (*Node, error) {
	dsn, err := readSecret(cfg.DatabaseDSNFile)
	if err != nil {
		return nil, err
	}
	if err := Migrate(dsn); err != nil {
		return nil, err
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("institutionnode: connect to its database: %w", err)
	}
	key, err := os.ReadFile(cfg.KeyFile)
	if err != nil || len(key) != envelope.DEKSize {
		pool.Close()
		return nil, fmt.Errorf("institutionnode: the node key is unreadable or not %d bytes", envelope.DEKSize)
	}
	n := &Node{cfg: cfg, db: pool, key: key}
	if cfg.CacheAddr != "" {
		pw, err := readSecret(cfg.CachePasswordFile)
		if err != nil {
			pool.Close()
			return nil, err
		}
		n.cache = redis.NewClient(&redis.Options{Addr: cfg.CacheAddr, Username: cfg.CacheUser, Password: pw})
	}
	if err := os.MkdirAll(cfg.StoragePath, 0o700); err != nil {
		n.Close()
		return nil, err
	}
	return n, nil
}

// Close releases the node's connections.
func (n *Node) Close() {
	n.db.Close()
	if n.cache != nil {
		_ = n.cache.Close()
	}
}

// Config is the node's configuration.
func (n *Node) Config() Config { return n.cfg }

// Migrate brings an institution database's schema current.
func Migrate(dsn string) error {
	src, err := iofs.New(migrations.FS, ".")
	if err != nil {
		return err
	}
	m, err := migrate.NewWithSourceInstance("iofs", src, dsn)
	if err != nil {
		return fmt.Errorf("institutionnode: open migrator: %w", err)
	}
	defer func() { _, _ = m.Close() }()
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("institutionnode: migrate: %w", err)
	}
	return nil
}

// tables maps each kind to the node table that holds it.
var tables = map[institution.Kind]string{
	institution.KindSourceDocument:     "inst_documents",
	institution.KindDocumentClaims:     "inst_document_claims",
	institution.KindBlockClaims:        "inst_block_claims",
	institution.KindCredential:         "inst_credentials",
	institution.KindCredentialOpenings: "inst_credential_openings",
	institution.KindAttestation:        "inst_verification_attestations",
}

func (n *Node) aad(kind institution.Kind, id string) envelope.DataAAD {
	return envelope.DataAAD{TenantID: n.cfg.InstitutionID.String(), InstitutionID: n.cfg.InstitutionID.String(),
		ObjectType: string(kind), ObjectID: id, Field: "content", SchemaVersion: 1, DEKID: n.cfg.NodeID}
}

func (n *Node) seal(kind institution.Kind, id string, plain []byte) ([]byte, error) {
	s, err := envelope.Seal(n.key, n.aad(kind, id), plain)
	if err != nil {
		return nil, err
	}
	return s.Encode()
}

func (n *Node) open(kind institution.Kind, id string, ct []byte) ([]byte, error) {
	s, err := envelope.Decode(ct)
	if err != nil {
		return nil, err
	}
	return envelope.Open(n.key, n.aad(kind, id), s)
}

var objectIDPattern = regexp.MustCompile(`^[A-Za-z0-9:._-]{1,128}$`)

// Put stores one object, encrypted under the node's key. Storing the same id
// twice with the same content is the same answer.
func (n *Node) Put(ctx context.Context, kind institution.Kind, id string, value []byte) error {
	table, ok := tables[kind]
	if !ok || !objectIDPattern.MatchString(id) || len(value) == 0 {
		return fmt.Errorf("institutionnode: cannot store %s %q", kind, id)
	}
	if existing, err := n.Get(ctx, kind, id); err == nil {
		if string(existing) == string(value) {
			return nil
		}
		return fmt.Errorf("institutionnode: %s %s is already stored with other content", kind, id)
	}
	ct, err := n.seal(kind, id, value)
	if err != nil {
		return err
	}
	switch kind {
	case institution.KindSourceDocument:
		var doc struct {
			SignedBytes []byte `json:"signed_bytes"`
			KeyID       string `json:"key_id"`
		}
		if err := json.Unmarshal(value, &doc); err != nil || len(doc.SignedBytes) == 0 {
			return errors.New("institutionnode: a document is stored with its signed bytes")
		}
		d := sha256.Sum256(doc.SignedBytes)
		_, err = n.db.Exec(ctx, `INSERT INTO inst_documents (object_id, content_ct, source_document_digest, document_issuer_key_id)
			VALUES ($1,$2,$3,$4)`, id, ct, d[:], doc.KeyID)
	case institution.KindCredential, institution.KindAttestation:
		d := sha256.Sum256(institution.SignedBytesOf(value))
		col := "credential_digest"
		if kind == institution.KindAttestation {
			col = "attestation_digest"
		}
		_, err = n.db.Exec(ctx, fmt.Sprintf(`INSERT INTO %s (object_id, content_ct, %s) VALUES ($1,$2,$3)`, table, col), id, ct, d[:])
	default:
		_, err = n.db.Exec(ctx, fmt.Sprintf(`INSERT INTO %s (object_id, content_ct) VALUES ($1,$2)`, table), id, ct)
	}
	if err != nil {
		return fmt.Errorf("institutionnode: store %s: %w", kind, err)
	}
	return nil
}

// Get reads one object back.
func (n *Node) Get(ctx context.Context, kind institution.Kind, id string) ([]byte, error) {
	table, ok := tables[kind]
	if !ok {
		return nil, institution.ErrNotFound
	}
	var ct []byte
	err := n.db.QueryRow(ctx, fmt.Sprintf(`SELECT content_ct FROM %s WHERE object_id = $1`, table), id).Scan(&ct)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, institution.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return n.open(kind, id, ct)
}

// DocumentByDigest implements institution.Backend.
func (n *Node) DocumentByDigest(ctx context.Context, digest string) ([]byte, error) {
	d, err := base64.RawURLEncoding.DecodeString(digest)
	if err != nil {
		return nil, institution.ErrNotFound
	}
	var id string
	if err := n.db.QueryRow(ctx, `SELECT object_id FROM inst_documents WHERE source_document_digest = $1 LIMIT 1`, d).
		Scan(&id); err != nil {
		return nil, institution.ErrNotFound
	}
	return n.Get(ctx, institution.KindSourceDocument, id)
}

// UseNonce implements institution.Backend.
func (n *Node) UseNonce(ctx context.Context, nonce string) error {
	tag, err := n.db.Exec(ctx, `INSERT INTO inst_release_nonces (nonce) VALUES ($1) ON CONFLICT DO NOTHING`, nonce)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return institution.ErrReplayed
	}
	return nil
}

// AuthorizationKey is the uKYC key this node's release code trusts.
func (n *Node) AuthorizationKey() (institution.AuthorizationKey, error) {
	pub, err := base64.RawURLEncoding.DecodeString(n.cfg.AuthorizationKey)
	if err != nil {
		return institution.AuthorizationKey{}, fmt.Errorf("institutionnode: the authorization key: %w", err)
	}
	return institution.AuthorizationKey{KeyID: n.cfg.AuthorizationKeyID, Public: pub}, nil
}

// capturePath is where a capture lives in the node's own storage.
func (n *Node) capturePath(ref string) string {
	sum := sha256.Sum256([]byte(ref))
	return filepath.Join(n.cfg.StoragePath, "captures", fmt.Sprintf("%x.bin", sum[:16]))
}
