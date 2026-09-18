package trust_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
)

type env struct {
	pool     *pgxpool.Pool
	owner    *pgxpool.Pool
	app      *applier.Applier
	platform uuid.UUID
	signer   *signing.LocalSigner
	keys     trust.PinnedKeys
}

func connect(t *testing.T, name string) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv(name)
	if dsn == "" {
		t.Skipf("Skipping trust registry test: set %s", name)
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(context.Background()); err != nil {
		t.Skipf("Skipping: %v", err)
	}
	return pool
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v", err)
	}
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{pool: connect(t, "APP_DSN"), owner: connect(t, "MIGRATE_DSN")}
	k := func(p string) []byte { return []byte("trust-test-" + p + "-key-0123456789abcdefghijklmnop") }
	digests, err := digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent: k("event"), digest.PurposeAudit: k("audit"), digest.PurposeIndex: k("index"), digest.PurposeScoring: k("scoring"),
	})
	must(t, err)
	e.app, err = applier.New(e.pool, digests)
	must(t, err)
	e.platform, err = trust.PlatformTenant(context.Background(), e.pool)
	must(t, err)
	e.signer = newSigner(t, "platform/registry_ops/v1")
	e.keys = trust.PinnedKeys{e.signer.KeyID(): e.signer.PublicKey()}
	return e
}

func newSigner(t *testing.T, keyID string) *signing.LocalSigner {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	s, err := signing.NewLocalSigner(keyID, signing.PurposeRegistryOps, private)
	must(t, err)
	return s
}

// registry gives each test its own trust domain, so the shared development
// database never mixes one test's log into another's.
func (e *env) registry(t *testing.T) *trust.Log {
	t.Helper()
	l, err := trust.NewLog(e.app, e.pool, e.signer, "test-"+strings.ReplaceAll(uuid.NewString(), "-", "")[:16], e.platform, "svc_trust")
	must(t, err)
	return l
}

type testBody struct {
	Note  string `json:"note"`
	Index int    `json:"index"`
}

func (e *env) append(t *testing.T, l *trust.Log, n int) {
	t.Helper()
	for i := range n {
		_, err := l.Append(context.Background(), trust.EntryDocumentIssuerKeyChanged, testBody{Note: "entry", Index: i})
		must(t, err)
	}
}

func (e *env) entries(t *testing.T, l *trust.Log) []trust.Entry {
	t.Helper()
	out, err := trust.Entries(context.Background(), e.pool, l.RegistryID(), 1, 0)
	must(t, err)
	return out
}

// Appenders racing each other still produce one gapless, chained, signed log,
// and every append is on the platform's audit chain.
func TestEntriesAreGaplessChainedAndSigned(t *testing.T) {
	e := newEnv(t)
	l := e.registry(t)
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := l.Append(context.Background(), trust.EntryDocumentIssuerKeyChanged, testBody{Note: "concurrent", Index: i})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		must(t, err)
	}

	entries := e.entries(t, l)
	if len(entries) != n {
		t.Fatalf("%d entries, want %d", len(entries), n)
	}
	for i, en := range entries {
		if en.LogSeq != int64(i+1) {
			t.Fatalf("entry %d has log_seq %d: the log has a gap", i, en.LogSeq)
		}
	}
	must(t, trust.VerifyEntries(l.RegistryID(), trust.Genesis(), entries, e.keys))

	var audited int
	must(t, e.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_records
		WHERE tenant_id = $1 AND audit_type = $2 AND target_id LIKE $3 || ':%'`,
		e.platform, trust.AuditEntryAppended, l.RegistryID()).Scan(&audited))
	if audited != n {
		t.Fatalf("%d appends on the platform audit chain, want %d", audited, n)
	}
}

// Every trust domain is its own log, and an entry signed for one does not
// verify as another's.
func TestTwoRegistriesAreSeparateLogs(t *testing.T) {
	e := newEnv(t)
	a, b := e.registry(t), e.registry(t)
	e.append(t, a, 2)
	e.append(t, b, 1)
	if got := e.entries(t, b); len(got) != 1 || got[0].LogSeq != 1 {
		t.Fatalf("registry b: %+v, want its own entry 1", got)
	}
	spliced := e.entries(t, a)[:1]
	if err := trust.VerifyEntries(b.RegistryID(), trust.Genesis(), spliced, e.keys); !errors.Is(err, trust.ErrForeignEntry) {
		t.Fatalf("registry a's entry verified as b's: %v", err)
	}
	spliced[0].RegistryID = b.RegistryID()
	if err := trust.VerifyEntries(b.RegistryID(), trust.Genesis(), spliced, e.keys); !errors.Is(err, trust.ErrSignatureMismatch) {
		t.Fatalf("an entry relabelled into registry b verified: %v", err)
	}
}

// The database refuses anything but the true next entry, and any change to an
// entry or checkpoint once written.
func TestTheDatabaseAdmitsOnlyATrueChain(t *testing.T) {
	e := newEnv(t)
	l := e.registry(t)
	e.append(t, l, 2)
	head := e.entries(t, l)[1]
	_, _, err := l.IssueCheckpoint(context.Background())
	must(t, err)

	insert := func(seq int64, prev, hash []byte) error {
		_, err := e.pool.Exec(context.Background(), `
			INSERT INTO registry_entries (registry_id, log_seq, entry_type, body, body_digest, prev_entry_hash, entry_hash,
				signed_bytes, signature, signer_key_id)
			VALUES ($1,$2,'KEY_RETIRED','{}',$3,$4,$5,'x',$6,'k')`,
			l.RegistryID(), seq, make([]byte, 32), prev, hash, make([]byte, 64))
		return err
	}
	good := func(seq int64, prev []byte) []byte {
		return trust.EntryHash(prev, seq, trust.EntryKeyRetired, make([]byte, 32))
	}
	cases := []struct {
		name       string
		err        error
		constraint string
		code       string
	}{
		{"a skipped sequence number", insert(4, head.EntryHash, good(4, head.EntryHash)), "registry_entries_gapless", "23514"},
		{"an entry that does not chain", insert(3, make([]byte, 32), good(3, make([]byte, 32))), "registry_entries_chained", "23514"},
		{"an entry hash that is not its contents' hash", insert(3, head.EntryHash, make([]byte, 32)), "registry_entries_hash_matches", "23514"},
		{"an edited entry", execErr(e.pool, `UPDATE registry_entries SET body = '{"x":1}' WHERE registry_id = $1`, l.RegistryID()), "", "42501"},
		{"a deleted entry", execErr(e.pool, `DELETE FROM registry_entries WHERE registry_id = $1`, l.RegistryID()), "", "42501"},
		{"a checkpoint over a head that is not the log's", execErr(e.pool, `
			INSERT INTO registry_checkpoints (registry_id, checkpoint_seq, tree_size, head_hash, issued_at, signed_bytes, signature, signer_key_id)
			VALUES ($1, 2, 2, $2, now(), 'x', $3, 'k')`, l.RegistryID(), make([]byte, 32), make([]byte, 64)), "", "23514"},
		{"an edited checkpoint", execErr(e.pool, `UPDATE registry_checkpoints SET tree_size = 1 WHERE registry_id = $1`, l.RegistryID()), "", "42501"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var pgErr *pgconn.PgError
			if !errors.As(tc.err, &pgErr) {
				t.Fatalf("the database allowed it (%v)", tc.err)
			}
			if pgErr.Code != tc.code || (tc.constraint != "" && pgErr.ConstraintName != tc.constraint) {
				t.Fatalf("refused with %s %q (%s), want %s %q", pgErr.Code, pgErr.ConstraintName, pgErr.Message, tc.code, tc.constraint)
			}
		})
	}
}

func execErr(pool *pgxpool.Pool, sql string, args ...any) error {
	_, err := pool.Exec(context.Background(), sql, args...)
	return err
}

// tamper rewrites an entry as the schema owner with the triggers off: the
// attack the signatures and checkpoints exist for.
func (e *env) tamper(t *testing.T, l *trust.Log, sql string, args ...any) {
	t.Helper()
	ctx := context.Background()
	tx, err := e.owner.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `ALTER TABLE registry_entries DISABLE TRIGGER USER`)
	must(t, err)
	_, err = tx.Exec(ctx, sql, args...)
	must(t, err)
	_, err = tx.Exec(ctx, `ALTER TABLE registry_entries ENABLE TRIGGER USER`)
	must(t, err)
	must(t, tx.Commit(ctx))
}

// rechain recomputes every digest and hash after an edit, as a thorough
// attacker would, and optionally re-signs everything with a key they hold.
func (e *env) rechain(t *testing.T, l *trust.Log, with *signing.LocalSigner) {
	t.Helper()
	prev := trust.Genesis()
	for _, en := range e.entries(t, l) {
		body, err := canonjson.Canonicalize(en.Body)
		must(t, err)
		d := sha256.Sum256(body)
		hash := trust.EntryHash(prev, en.LogSeq, en.Type, d[:])
		signed, sig := en.SignedBytes, en.Signature
		keyID := en.SignerKeyID
		if with != nil {
			s, err := signing.Sign(with, signing.CtxRegistryEntry, signing.Header{Typ: "RegistryEntry"}, map[string]any{
				"registry_id": en.RegistryID, "log_seq": en.LogSeq, "prev_entry_hash": b64(prev),
				"entry_type": string(en.Type), "body_digest": b64(d[:]),
			})
			must(t, err)
			signed, sig, keyID = s.SignedBytes, s.Bytes, s.KeyID
		}
		e.tamper(t, l, `UPDATE registry_entries SET body_digest = $3, prev_entry_hash = $4, entry_hash = $5,
			signed_bytes = $6, signature = $7, signer_key_id = $8 WHERE registry_id = $1 AND log_seq = $2`,
			l.RegistryID(), en.LogSeq, d[:], prev, hash, signed, sig, keyID)
		prev = hash
	}
}

// Each layer catches the rewrite the layer before it cannot.
func TestARewriteIsDetected(t *testing.T) {
	ctx := context.Background()

	t.Run("an edited body", func(t *testing.T) {
		e := newEnv(t)
		l := e.registry(t)
		e.append(t, l, 3)
		e.tamper(t, l, `UPDATE registry_entries SET body = '{"index":1,"note":"forged"}' WHERE registry_id = $1 AND log_seq = 2`, l.RegistryID())
		if err := trust.VerifyEntries(l.RegistryID(), trust.Genesis(), e.entries(t, l), e.keys); !errors.Is(err, trust.ErrBodyAltered) {
			t.Fatalf("verify: %v, want a body digest failure", err)
		}
	})

	t.Run("an edited body with every hash recomputed", func(t *testing.T) {
		e := newEnv(t)
		l := e.registry(t)
		e.append(t, l, 3)
		e.tamper(t, l, `UPDATE registry_entries SET body = '{"index":1,"note":"forged"}' WHERE registry_id = $1 AND log_seq = 2`, l.RegistryID())
		e.rechain(t, l, nil)
		err := trust.VerifyEntries(l.RegistryID(), trust.Genesis(), e.entries(t, l), e.keys)
		if !errors.Is(err, trust.ErrSignatureMismatch) || !strings.Contains(err.Error(), "entry 2") {
			t.Fatalf("verify: %v, want entry 2's signature to no longer cover it", err)
		}
	})

	t.Run("a log re-signed with the attacker's own key", func(t *testing.T) {
		e := newEnv(t)
		l := e.registry(t)
		e.append(t, l, 3)
		e.rechain(t, l, newSigner(t, "platform/registry_ops/attacker"))
		if err := trust.VerifyEntries(l.RegistryID(), trust.Genesis(), e.entries(t, l), e.keys); !errors.Is(err, trust.ErrUntrustedSigner) {
			t.Fatalf("verify: %v, want an untrusted signer", err)
		}
	})

	// Someone holding the registry_ops key can rewrite and re-sign the whole log
	// consistently. What they cannot do is match a checkpoint an institution
	// took and stored before the rewrite.
	t.Run("a rewrite by the key holder, against an earlier checkpoint", func(t *testing.T) {
		e := newEnv(t)
		l := e.registry(t)
		e.append(t, l, 3)
		held, _, err := l.IssueCheckpoint(ctx)
		must(t, err)
		e.tamper(t, l, `UPDATE registry_entries SET body = '{"index":1,"note":"forged"}' WHERE registry_id = $1 AND log_seq = 2`, l.RegistryID())
		e.rechain(t, l, e.signer)

		rewritten := e.entries(t, l)
		must(t, trust.VerifyEntries(l.RegistryID(), trust.Genesis(), rewritten, e.keys))
		if err := trust.VerifyCheckpoint(held, rewritten, e.keys); !errors.Is(err, trust.ErrHashAltered) {
			t.Fatalf("the held checkpoint accepted a rewritten log: %v", err)
		}
	})
}

// A checkpoint is due after enough entries, or once the oldest has waited long
// enough, and verifies against the entries it covers.
func TestCheckpointsFollowTheirCadence(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.registry(t)
	byCount := trust.CheckpointPolicy{Every: 5, Interval: time.Hour}

	if _, due, err := l.IssueCheckpointIfDue(ctx, byCount); err != nil || due {
		t.Fatalf("an empty registry was checkpointed (%v)", err)
	}
	e.append(t, l, 4)
	if _, due, err := l.IssueCheckpointIfDue(ctx, byCount); err != nil || due {
		t.Fatalf("checkpointed after 4 of 5 entries (%v)", err)
	}
	e.append(t, l, 1)
	cp, due, err := l.IssueCheckpointIfDue(ctx, byCount)
	if err != nil || !due || cp.Seq != 1 || cp.TreeSize != 5 {
		t.Fatalf("after 5 entries: %+v, due %v, %v", cp, due, err)
	}
	must(t, trust.VerifyCheckpoint(cp, e.entries(t, l), e.keys))
	if _, due, err := l.IssueCheckpointIfDue(ctx, byCount); err != nil || due {
		t.Fatalf("the same head was checkpointed twice (%v)", err)
	}

	e.append(t, l, 1)
	byTime := trust.CheckpointPolicy{Every: 1000, Interval: time.Millisecond}
	time.Sleep(5 * time.Millisecond)
	if cp, due, err := l.IssueCheckpointIfDue(ctx, byTime); err != nil || !due || cp.Seq != 2 || cp.TreeSize != 6 {
		t.Fatalf("after the interval: %+v, due %v, %v", cp, due, err)
	}

	forged := cp
	forged.TreeSize = 4
	if err := trust.VerifyCheckpoint(forged, e.entries(t, l), e.keys); !errors.Is(err, trust.ErrSignatureMismatch) {
		t.Fatalf("a checkpoint whose columns were changed after signing verified: %v", err)
	}
}

// Issuers racing each other settle on one checkpoint per head.
func TestConcurrentCheckpointIssuersSettleOnOne(t *testing.T) {
	e := newEnv(t)
	l := e.registry(t)
	e.append(t, l, 3)
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		issued int
	)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, did, err := l.IssueCheckpoint(context.Background())
			if err != nil {
				t.Errorf("IssueCheckpoint: %v", err)
			}
			if did {
				mu.Lock()
				issued++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if issued != 1 {
		t.Fatalf("%d checkpoints issued for one head", issued)
	}
}

// An append commits and rolls back with the unit it belongs to, and cannot be
// taken before the unit's row locks.
func TestAnAppendBelongsToItsUnit(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.registry(t)

	err := e.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		_, err := l.AppendIn(ctx, u, trust.EntryKeyRetired, testBody{Note: "no locks"})
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "row locks") {
		t.Fatalf("appended before the unit's locks: %v", err)
	}

	boom := errors.New("the domain transition failed")
	err = e.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		must(t, u.Lock(ctx))
		if _, err := l.AppendIn(ctx, u, trust.EntryKeyRetired, testBody{Note: "rolled back"}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("unit: %v", err)
	}
	if got := e.entries(t, l); len(got) != 0 {
		t.Fatalf("%d entries survived the unit's rollback", len(got))
	}
}

// A signer that does not answer fails the append and leaves nothing behind,
// rather than holding the registry head indefinitely.
func TestAnUnansweringSignerFailsTheAppend(t *testing.T) {
	e := newEnv(t)
	restore := trust.SetSignTimeout(50 * time.Millisecond)
	defer restore()
	hung := &hungSigner{LocalSigner: e.signer, release: make(chan struct{})}
	defer close(hung.release)
	l, err := trust.NewLog(e.app, e.pool, hung, "test-"+strings.ReplaceAll(uuid.NewString(), "-", "")[:16], e.platform, "svc_trust")
	must(t, err)

	if _, err := l.Append(context.Background(), trust.EntryKeyRetired, testBody{Note: "hung"}); !errors.Is(err, trust.ErrSignerUnavailable) {
		t.Fatalf("append with a hung signer: %v", err)
	}
	if got := e.entries(t, l); len(got) != 0 {
		t.Fatalf("%d entries were written without a signature", len(got))
	}
}

type hungSigner struct {
	*signing.LocalSigner
	release chan struct{}
}

func (h *hungSigner) Sign(b []byte) ([]byte, error) {
	<-h.release
	return h.LocalSigner.Sign(b)
}

func TestOnlyARegistryOpsKeyWritesTheLog(t *testing.T) {
	e := newEnv(t)
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	status, err := signing.NewLocalSigner("bank/status/v1", signing.PurposeStatusSigning, private)
	must(t, err)
	if _, err := trust.NewLog(e.app, e.pool, status, "test-x", e.platform, "svc_trust"); err == nil {
		t.Fatal("a status_signing key was accepted as the registry signer")
	}
	for _, bad := range []string{"", "Upper", "has space", strings.Repeat("a", 65)} {
		if _, err := trust.NewLog(e.app, e.pool, e.signer, bad, e.platform, "svc_trust"); err == nil {
			t.Fatalf("registry id %q was accepted", bad)
		}
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
