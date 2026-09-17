package checkpoint_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/audit/audittest"
	"ukyc/services/api-gateway/internal/kernel/checkpoint"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

type env struct {
	pool     *pgxpool.Pool
	app      *applier.Applier
	signer   *signing.LocalSigner
	tenantID uuid.UUID
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		t.Skip("Skipping checkpoint test: set APP_DSN")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(context.Background()); err != nil {
		t.Skipf("Skipping: %v", err)
	}
	k := func(p string) []byte { return []byte("checkpoint-test-" + p + "-key-0123456789abcdefghijk") }
	keys, err := digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent: k("event"), digest.PurposeAudit: k("audit"), digest.PurposeIndex: k("index"), digest.PurposeScoring: k("scoring"),
	})
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	app, err := applier.New(pool, keys)
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := signing.NewLocalSigner("platform/registry_ops/v1", signing.PurposeRegistryOps, private)
	if err != nil {
		t.Fatalf("NewLocalSigner: %v", err)
	}
	e := &env{pool: pool, app: app, signer: signer, tenantID: uuid.Must(uuid.NewV7())}
	if _, err := pool.Exec(context.Background(), `INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','checkpoint test')`, e.tenantID); err != nil {
		t.Fatalf("tenant: %v", err)
	}
	return e
}

func (e *env) issuer(t *testing.T, policy checkpoint.Policy) *checkpoint.Issuer {
	t.Helper()
	i, err := checkpoint.NewIssuer(e.app, e.pool, e.signer, "svc_audit", policy)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	return i
}

func (e *env) append(t *testing.T, n int) {
	t.Helper()
	for range n {
		if err := e.app.Audit(context.Background(), applier.AuditEntry{
			TenantID: e.tenantID, AuditType: "TEST_EVENT", Actor: applier.Actor{Kind: fsm.ActorService, ID: "svc_test"},
			Outcome: audit.OutcomeSuccess,
		}); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
}

var everyThousand = checkpoint.Policy{Every: 1000, Interval: time.Hour}

func TestACheckpointSignsTheChainHeadAndVerifiesAgainstAPinnedKey(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	i := e.issuer(t, everyThousand)

	if _, issued, err := i.Issue(ctx, e.tenantID); err != nil || issued {
		t.Fatalf("a checkpoint for an empty chain: issued=%v err=%v", issued, err)
	}
	e.append(t, 5)
	cp, issued, err := i.Issue(ctx, e.tenantID)
	if err != nil || !issued || cp.Seq != 1 || cp.LastSeq != 5 {
		t.Fatalf("Issue: %+v issued=%v err=%v", cp, issued, err)
	}
	stored, err := checkpoint.Latest(ctx, e.pool, e.tenantID)
	if err != nil || stored.ID != cp.ID {
		t.Fatalf("Latest: %v %v", stored.ID, err)
	}

	chain := audittest.ReadChain(t, e.pool, e.tenantID)
	if err := checkpoint.Verify(stored, e.signer.PublicKey(), chain); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// The issuance itself is on the chain, after the head it signed.
	if got := chain[len(chain)-1].Record.AuditType; got != checkpoint.AuditIssued || int64(len(chain)) != cp.LastSeq+1 {
		t.Fatalf("last record %s at %d", got, len(chain))
	}

	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := checkpoint.Verify(stored, other, chain); !errors.Is(err, signing.ErrBadSignature) {
		t.Fatalf("a checkpoint verified under a key nobody pinned: %v", err)
	}
	// Columns changed after signing, consistently with the chain: only the
	// signature can tell.
	forged := stored
	forged.LastSeq, forged.HeadHash = 4, chain[3].RecordHash
	if err := checkpoint.Verify(forged, e.signer.PublicKey(), chain); err == nil {
		t.Fatal("columns changed after signing still verified")
	}
	// History rewritten with every later hash recomputed: the chain is
	// internally consistent again, and only the signed head can tell.
	recomputed := append([]audit.Link(nil), chain...)
	prev := audit.Genesis()
	for n := range recomputed {
		if n == 2 {
			recomputed[n].Record.ActorID = "someone_else"
		}
		hash, err := audit.ComputeHash(prev, recomputed[n].Seq, recomputed[n].Record)
		if err != nil {
			t.Fatalf("ComputeHash: %v", err)
		}
		recomputed[n].PrevHash, recomputed[n].RecordHash, prev = prev, hash, hash
	}
	if err := audit.VerifyChain(audit.Genesis(), recomputed); err != nil {
		t.Fatalf("the recomputed chain should verify on its own: %v", err)
	}
	if err := checkpoint.Verify(stored, e.signer.PublicKey(), recomputed); err == nil {
		t.Fatal("a rewritten chain with recomputed hashes verified against the checkpoint")
	}
	rewritten := append([]audit.Link(nil), chain...)
	rewritten[2].Record.ActorID = "someone_else"
	if err := checkpoint.Verify(stored, e.signer.PublicKey(), rewritten); err == nil {
		t.Fatal("a rewritten record before the checkpoint still verified")
	}
	if err := checkpoint.Verify(stored, e.signer.PublicKey(), chain[:3]); err == nil {
		t.Fatal("a chain that stops short of the checkpoint verified")
	}

	// A second checkpoint extends the first.
	e.append(t, 2)
	next, issued, err := i.Issue(ctx, e.tenantID)
	if err != nil || !issued || next.Seq != 2 || next.LastSeq != 8 {
		t.Fatalf("second checkpoint: %+v issued=%v err=%v", next, issued, err)
	}
	if err := checkpoint.Verify(next, e.signer.PublicKey(), audittest.ReadChain(t, e.pool, e.tenantID)); err != nil {
		t.Fatalf("Verify second: %v", err)
	}

	if _, err := checkpoint.NewIssuer(e.app, e.pool, mustSigner(t, signing.PurposeCredentialSigning), "svc_audit", everyThousand); err == nil {
		t.Fatal("a credential-signing key was accepted for audit checkpoints")
	}
}

func mustSigner(t *testing.T, purpose signing.Purpose) *signing.LocalSigner {
	t.Helper()
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	s, err := signing.NewLocalSigner("k", purpose, private)
	if err != nil {
		t.Fatalf("NewLocalSigner: %v", err)
	}
	return s
}

func TestTheDatabaseRefusesInadmissibleCheckpoints(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.append(t, 3)
	cp, _, err := e.issuer(t, everyThousand).Issue(ctx, e.tenantID)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	insert := func(seq, last int64, head []byte) error {
		_, err := e.pool.Exec(ctx, `
			INSERT INTO audit_checkpoints (checkpoint_id, tenant_id, checkpoint_seq, last_seq, head_hash, issued_at,
				signed_bytes, signature, signer_key_id, signer_public_key)
			VALUES ($1,$2,$3,$4,$5, now(), '\x00', $6, 'k', $7)`,
			uuid.New(), e.tenantID, seq, last, head, make([]byte, 64), make([]byte, 32))
		return err
	}
	var head4 []byte
	if err := e.pool.QueryRow(ctx, `SELECT record_hash FROM audit_records WHERE tenant_id = $1 AND seq = 4`, e.tenantID).Scan(&head4); err != nil {
		t.Fatalf("read seq 4: %v", err)
	}

	for _, tc := range []struct {
		name, constraint string
		err              error
	}{
		{"a head that is not the chain's", "audit_checkpoints_head_matches_chain", insert(2, 4, make([]byte, 32))},
		{"a skipped checkpoint number", "audit_checkpoints_consecutive", insert(3, 4, head4)},
		{"a checkpoint that does not advance", "audit_checkpoints_advance", insert(2, 3, cp.HeadHash)},
	} {
		var pgErr *pgconn.PgError
		if !errors.As(tc.err, &pgErr) || pgErr.ConstraintName != tc.constraint {
			t.Errorf("%s: %v, want %s", tc.name, tc.err, tc.constraint)
		}
	}
	for _, sql := range []string{
		`UPDATE audit_checkpoints SET head_hash = sha256(head_hash) WHERE checkpoint_id = $1`,
		`DELETE FROM audit_checkpoints WHERE checkpoint_id = $1`,
	} {
		if _, err := e.pool.Exec(ctx, sql, cp.ID); err == nil {
			t.Errorf("the database allowed %q", sql)
		}
	}
}

// T-AU-06.
func TestAcknowledgmentChecksTheHeadAndRaisesAnAlertWhenItDiffers(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	i := e.issuer(t, everyThousand)
	e.append(t, 4)
	cp, _, err := i.Issue(ctx, e.tenantID)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	wrong := checkpoint.AcknowledgeRequest{TenantID: e.tenantID, CheckpointSeq: cp.Seq, HeadHash: make([]byte, 32), Principal: "prin_audit"}
	if err := i.Acknowledge(ctx, wrong); !fsm.IsCode(err, fsm.CodePreconditionFailed) || !strings.Contains(err.Error(), checkpoint.ReasonHeadMismatch) {
		t.Fatalf("a wrong head was acknowledged: %v", err)
	}
	var alerts int
	if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM audit_records WHERE tenant_id = $1 AND audit_type = $2 AND outcome = 'FAILED'`,
		e.tenantID, checkpoint.AuditIntegrityAlert).Scan(&alerts); err != nil || alerts != 1 {
		t.Fatalf("%d integrity alerts (%v), want 1", alerts, err)
	}

	right := wrong
	right.HeadHash = cp.HeadHash
	for range 2 {
		if err := i.Acknowledge(ctx, right); err != nil {
			t.Fatalf("Acknowledge: %v", err)
		}
	}
	acked, err := checkpoint.Load(ctx, e.pool, e.tenantID, cp.Seq)
	if err != nil || !acked.Acknowledged() || acked.AcknowledgedBy != "prin_audit" {
		t.Fatalf("after acknowledgment: %+v %v", acked, err)
	}
	var records int
	if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM audit_records WHERE tenant_id = $1 AND audit_type = $2`,
		e.tenantID, checkpoint.AuditAcknowledged).Scan(&records); err != nil || records != 1 {
		t.Fatalf("%d acknowledgment records for two identical acknowledgments (%v)", records, err)
	}
	if err := i.Acknowledge(ctx, checkpoint.AcknowledgeRequest{TenantID: uuid.Must(uuid.NewV7()), CheckpointSeq: cp.Seq,
		HeadHash: cp.HeadHash, Principal: "prin_other"}); !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("another tenant acknowledged this checkpoint: %v", err)
	}
	if err := audittest.VerifyTenant(t, e.pool, e.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestACheckpointIsDueByCountOrAgeAndNeverForItsOwnRecords(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	i := e.issuer(t, checkpoint.Policy{Every: 3, Interval: time.Hour})

	e.append(t, 2)
	if _, issued, err := i.IssueIfDue(ctx, e.tenantID); err != nil || issued {
		t.Fatalf("two recent records: issued=%v err=%v", issued, err)
	}
	e.append(t, 1)
	cp, issued, err := i.IssueIfDue(ctx, e.tenantID)
	if err != nil || !issued || cp.LastSeq != 3 {
		t.Fatalf("three records: %+v issued=%v err=%v", cp, issued, err)
	}

	// Only the issuance record is uncovered now. Even with the interval long
	// past, an idle tenant is not checkpointed again.
	idle := e.issuer(t, checkpoint.Policy{Every: 1000, Interval: time.Nanosecond})
	if _, issued, err := idle.IssueIfDue(ctx, e.tenantID); err != nil || issued {
		t.Fatalf("an idle tenant was checkpointed: issued=%v err=%v", issued, err)
	}
	e.append(t, 1)
	if _, issued, err := idle.IssueIfDue(ctx, e.tenantID); err != nil || !issued {
		t.Fatalf("a record past the interval was not checkpointed: issued=%v err=%v", issued, err)
	}
}

func TestConcurrentIssuersSettleOnOneCheckpointPerHead(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.append(t, 10)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := e.issuer(t, everyThousand).Issue(ctx, e.tenantID)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent issue: %v", err)
		}
	}
	all, err := checkpoint.List(ctx, e.pool, e.tenantID)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	chain := audittest.ReadChain(t, e.pool, e.tenantID)
	for _, cp := range all {
		if err := checkpoint.Verify(cp, e.signer.PublicKey(), chain); err != nil {
			t.Fatalf("checkpoint %d: %v", cp.Seq, err)
		}
	}
	if len(all) == 0 || all[0].LastSeq != 10 {
		t.Fatalf("checkpoints %+v", all)
	}
	if err := audittest.VerifyTenant(t, e.pool, e.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

// An attacker with owner access rewrites history after a checkpoint. The chain
// can be made to verify again by recomputing every hash, but the institution's
// acknowledgment of the earlier head no longer matches, and says so.
func TestAcknowledgmentDetectsAChainRewrittenAfterTheCheckpoint(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	migrateDSN := os.Getenv("MIGRATE_DSN")
	if migrateDSN == "" {
		t.Skip("Skipping: set MIGRATE_DSN to simulate an owner-level rewrite")
	}
	owner, err := pgxpool.New(ctx, migrateDSN)
	if err != nil {
		t.Fatalf("connect as owner: %v", err)
	}
	t.Cleanup(owner.Close)

	i := e.issuer(t, everyThousand)
	e.append(t, 3)
	cp, _, err := i.Issue(ctx, e.tenantID)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	tx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	for _, sql := range []string{
		`ALTER TABLE audit_records DISABLE TRIGGER USER`,
		`UPDATE audit_records SET record_hash = sha256(record_hash) WHERE tenant_id = '` + e.tenantID.String() + `' AND seq = 3`,
		`ALTER TABLE audit_records ENABLE TRIGGER USER`,
	} {
		if _, err := tx.Exec(ctx, sql); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("simulate rewrite: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit rewrite: %v", err)
	}

	err = i.Acknowledge(ctx, checkpoint.AcknowledgeRequest{TenantID: e.tenantID, CheckpointSeq: cp.Seq, HeadHash: cp.HeadHash, Principal: "prin_audit"})
	if !fsm.IsCode(err, fsm.CodePreconditionFailed) || !strings.Contains(err.Error(), checkpoint.ReasonChainRewritten) {
		t.Fatalf("acknowledging over a rewritten chain: %v", err)
	}
	var alerts int
	if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM audit_records WHERE tenant_id = $1 AND audit_type = $2 AND $3 = ANY(reason_codes)`,
		e.tenantID, checkpoint.AuditIntegrityAlert, checkpoint.ReasonChainRewritten).Scan(&alerts); err != nil || alerts != 1 {
		t.Fatalf("%d rewrite alerts (%v), want 1", alerts, err)
	}
	if err := checkpoint.Verify(cp, e.signer.PublicKey(), audittest.ReadChain(t, e.pool, e.tenantID)); err == nil {
		t.Fatal("the checkpoint verified against the rewritten chain")
	}
}
