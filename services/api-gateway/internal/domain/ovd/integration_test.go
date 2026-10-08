package ovd_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/blob"
	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/custody"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

type env struct {
	app       *pgxpool.Pool
	migrator  *pgxpool.Pool
	applier   *applier.Applier
	keys      *keyprovider.LocalKeyringProvider
	digests   *digest.Keyring
	blobs     *blob.FS
	blobRoot  string
	materials *ovd.Materials
	records   *ovd.Records

	tenantID, instID, sessionID uuid.UUID
}

func connect(t *testing.T, name string) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv(name)
	if dsn == "" {
		t.Skipf("Skipping OVD integration test: set %s", name)
	}
	p, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect %s: %v", name, err)
	}
	if err := p.Ping(context.Background()); err != nil {
		p.Close()
		t.Skipf("Skipping: PostgreSQL unreachable: %v", err)
	}
	t.Cleanup(p.Close)
	return p
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{
		app: connect(t, "APP_DSN"), migrator: connect(t, "MIGRATE_DSN"),
		tenantID: uuid.Must(uuid.NewV7()), instID: uuid.Must(uuid.NewV7()), sessionID: uuid.Must(uuid.NewV7()),
	}
	ctx := context.Background()

	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','ovd test')`, []any{e.tenantID}},
		{`INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
		  VALUES ($1,$2,$3,'Test Bank','ACTIVE','dev')`, []any{e.instID, e.tenantID, "LEI-" + e.instID.String()}},
		{`INSERT INTO verification_sessions (session_id, tenant_id, institution_id, session_type, subtype, state,
		  check_plan_version, created_by, expires_at)
		  VALUES ($1,$2,$3,'ONBOARDING_FULL','INITIAL','DOCUMENT_PENDING','plan-v1','prin_test', now() + interval '1 day')`,
			[]any{e.sessionID, e.tenantID, e.instID}},
	} {
		if _, err := e.app.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatalf("fixture: %v", err)
		}
	}

	var err error
	e.digests, err = digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent:   []byte("ovd-test-event-key-0123456789abcdefg"),
		digest.PurposeAudit:   []byte("ovd-test-audit-key-0123456789abcdefg"),
		digest.PurposeIndex:   []byte("ovd-test-index-key-0123456789abcdefg"),
		digest.PurposeScoring: []byte("ovd-test-scoring-key-0123456789abcde"),
	})
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	e.applier, err = applier.New(e.app, e.digests)
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}
	sink, err := custody.NewUnwrapAudit(e.applier)
	if err != nil {
		t.Fatalf("NewUnwrapAudit: %v", err)
	}
	e.keys, err = keyprovider.NewLocalKeyring(t.TempDir(), "dev", sink)
	if err != nil {
		t.Fatalf("NewLocalKeyring: %v", err)
	}
	for _, p := range keyprovider.KEKPurposes() {
		if _, err := e.keys.GenerateKEK(e.instID.String(), p); err != nil {
			t.Fatalf("GenerateKEK: %v", err)
		}
	}
	e.blobRoot = t.TempDir()
	e.blobs, err = blob.NewFS(e.blobRoot)
	if err != nil {
		t.Fatalf("NewFS: %v", err)
	}
	e.materials, err = ovd.NewMaterials(e.applier, e.app, e.keys, e.digests, e.blobs, "svc_ovd")
	if err != nil {
		t.Fatalf("NewMaterials: %v", err)
	}
	e.records, err = ovd.NewRecords(e.applier, e.app, e.keys, e.digests, e.materials, "svc_ovd")
	if err != nil {
		t.Fatalf("NewRecords: %v", err)
	}
	return e
}

func (e *env) serviceAuthz() keyprovider.DecryptAuthorization {
	return keyprovider.DecryptAuthorization{
		Principal: "svc_checks", PrincipalKind: keyprovider.KindService,
		InstitutionID: e.instID.String(), PurposeOfUse: keyprovider.UseVerificationProcessing,
		BasisRef: e.sessionID.String(),
	}
}

func (e *env) stage(t *testing.T, content []byte) uuid.UUID {
	t.Helper()
	id, err := e.materials.Stage(context.Background(), ovd.StageRequest{
		TenantID: e.tenantID, InstitutionID: e.instID, SessionID: e.sessionID,
		ContentType: "application/pdf", Content: bytes.NewReader(content), CommandID: uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	return id
}

func (e *env) materialState(t *testing.T, id uuid.UUID) (string, int) {
	t.Helper()
	var (
		state    string
		attempts int
	)
	if err := e.app.QueryRow(context.Background(),
		`SELECT state, purge_attempts FROM raw_document_materials WHERE material_id = $1`, id).Scan(&state, &attempts); err != nil {
		t.Fatalf("read material: %v", err)
	}
	return state, attempts
}

func (e *env) blobFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(e.blobRoot)
	if err != nil {
		t.Fatalf("read blob root: %v", err)
	}
	var out []string
	for _, entry := range entries {
		out = append(out, filepath.Join(e.blobRoot, entry.Name()))
	}
	return out
}

// ---------------------------------------------------------------- staging

func TestStagedMaterialNeverTouchesDiskInTheClear(t *testing.T) {
	e := newEnv(t)
	secret := []byte("SCANNED-DRIVING-LICENCE: a distinctive plaintext marker " + strings.Repeat("x", 200_000))

	id := e.stage(t, secret)

	files := e.blobFiles(t)
	if len(files) != 1 {
		t.Fatalf("%d blobs for one upload", len(files))
	}
	onDisk, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatalf("read blob: %v", err)
	}
	if bytes.Contains(onDisk, []byte("SCANNED-DRIVING-LICENCE")) {
		t.Fatal("the plaintext reached the blob store")
	}

	got, err := e.materials.ReadAll(context.Background(), e.tenantID, id, e.serviceAuthz())
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("the material did not round-trip")
	}
	if state, _ := e.materialState(t, id); state != "STAGED_ENCRYPTED" {
		t.Fatalf("staged material is %s", state)
	}
}

type brokenReader struct{ after int }

func (b *brokenReader) Read(p []byte) (int, error) {
	if b.after <= 0 {
		return 0, errors.New("upload connection dropped")
	}
	n := min(len(p), b.after)
	for i := range n {
		p[i] = 'x'
	}
	b.after -= n
	return n, nil
}

func TestAFailedUploadLeavesNoRowAndNoBlob(t *testing.T) {
	e := newEnv(t)

	_, err := e.materials.Stage(context.Background(), ovd.StageRequest{
		TenantID: e.tenantID, InstitutionID: e.instID, SessionID: e.sessionID,
		ContentType: "application/pdf", Content: &brokenReader{after: 100_000}, CommandID: uuid.NewString(),
	})
	if err == nil {
		t.Fatal("a broken upload was staged")
	}

	if files := e.blobFiles(t); len(files) != 0 {
		t.Fatalf("a failed upload left %d blobs behind", len(files))
	}
	var rows int
	if err := e.app.QueryRow(context.Background(),
		`SELECT count(*) FROM raw_document_materials WHERE session_id = $1`, e.sessionID).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 0 {
		t.Fatalf("a failed upload left %d rows", rows)
	}
}

func TestTheSameUploadTwiceIsStoredOnce(t *testing.T) {
	e := newEnv(t)
	content := []byte("the same electricity bill, uploaded twice")

	first := e.stage(t, content)
	second := e.stage(t, content)
	if first != second {
		t.Fatal("identical content under two commands was stored as two materials")
	}
	if files := e.blobFiles(t); len(files) != 1 {
		t.Fatalf("%d blobs for one piece of content; the duplicate was not cleaned up", len(files))
	}
}

func TestReadingMaterialNeedsAPurposeThatAllowsDocumentKeys(t *testing.T) {
	e := newEnv(t)
	id := e.stage(t, []byte("document"))

	// RELIER_ACCESS may open pii keys only; this material is under a document key.
	authz := e.serviceAuthz()
	authz.PurposeOfUse = keyprovider.UseRelierAccess
	authz.PrincipalKind = keyprovider.KindInstitution

	if _, err := e.materials.ReadAll(context.Background(), e.tenantID, id, authz); !errors.Is(err, keyprovider.ErrUnauthorized) {
		t.Fatalf("got %v, want ErrUnauthorized", err)
	}
}

func TestEveryUnwrapLandsOnTheTenantsAuditChain(t *testing.T) {
	// The item Sprint 1.1 carried: DEK_UNWRAPPED records on the real chain,
	// for successes and denials alike.
	e := newEnv(t)
	id := e.stage(t, []byte("document"))

	if _, err := e.materials.ReadAll(context.Background(), e.tenantID, id, e.serviceAuthz()); err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	denied := e.serviceAuthz()
	denied.PurposeOfUse = keyprovider.UseRelierAccess
	denied.PrincipalKind = keyprovider.KindInstitution
	_, _ = e.materials.ReadAll(context.Background(), e.tenantID, id, denied)

	rows, err := e.app.Query(context.Background(), `
		SELECT outcome, reason_codes, target_id FROM audit_records
		 WHERE tenant_id = $1 AND audit_type = $2 ORDER BY seq`, e.tenantID, custody.AuditDEKUnwrapped)
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	defer rows.Close()

	var outcomes []string
	for rows.Next() {
		var (
			outcome string
			reasons []string
			target  string
		)
		if err := rows.Scan(&outcome, &reasons, &target); err != nil {
			t.Fatalf("scan: %v", err)
		}
		if target != id.String() {
			t.Errorf("unwrap record targets %s, want the material", target)
		}
		// Reason codes are stored as a sorted set, so the purpose is found by
		// membership rather than position.
		named := false
		for _, r := range reasons {
			if strings.HasPrefix(r, custody.UseReasonPrefix) {
				named = true
			}
		}
		if !named {
			t.Errorf("unwrap record does not name its purpose of use: %v", reasons)
		}
		outcomes = append(outcomes, outcome)
	}
	if strings.Join(outcomes, ",") != "SUCCESS,DENIED" {
		t.Fatalf("unwrap audit outcomes are %v, want SUCCESS then DENIED", outcomes)
	}
}

// ---------------------------------------------------------------- purge

func (e *env) toPurgePending(t *testing.T, id uuid.UUID) {
	t.Helper()
	if err := e.materials.SchedulePurge(context.Background(), e.tenantID, id, uuid.NewString()); err != nil {
		t.Fatalf("SchedulePurge: %v", err)
	}
}

func TestPurgeDestroysTheKeyAndTheBlob(t *testing.T) {
	e := newEnv(t)
	id := e.stage(t, []byte("a document the customer asked us to delete"))
	e.toPurgePending(t, id)

	if err := e.materials.Purge(context.Background(), e.tenantID, id, uuid.NewString()); err != nil {
		t.Fatalf("Purge: %v", err)
	}

	if state, _ := e.materialState(t, id); state != "PURGED" {
		t.Fatalf("material is %s after purge", state)
	}
	if files := e.blobFiles(t); len(files) != 0 {
		t.Fatalf("%d blobs remain after purge", len(files))
	}

	var (
		keyLen    int
		destroyed bool
	)
	if err := e.app.QueryRow(context.Background(), `
		SELECT length(w.wrapped_key), w.destroyed_at IS NOT NULL
		  FROM wrapped_deks w JOIN raw_document_materials r ON r.dek_id = w.dek_id
		 WHERE r.material_id = $1`, id).Scan(&keyLen, &destroyed); err != nil {
		t.Fatalf("read key: %v", err)
	}
	if keyLen != 0 || !destroyed {
		t.Fatalf("after purge the wrapped key has %d bytes and destroyed=%v", keyLen, destroyed)
	}

	if _, err := e.materials.ReadAll(context.Background(), e.tenantID, id, e.serviceAuthz()); !errors.Is(err, ovd.ErrPurged) {
		t.Fatalf("reading purged material gave %v, want ErrPurged", err)
	}
}

func TestPurgedMaterialIsUnrecoverableEvenFromABackupOfTheBlob(t *testing.T) {
	// Crypto-shredding's actual claim: a copy of the ciphertext that survived
	// somewhere — a backup, a replica — is still useless once the key is gone.
	e := newEnv(t)
	id := e.stage(t, []byte("a document that must not come back"))

	files := e.blobFiles(t)
	backup, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatalf("take backup: %v", err)
	}

	var (
		w       keyprovider.WrappedDEK
		purpose string
	)
	read := func() error {
		return e.app.QueryRow(context.Background(), `
			SELECT w.dek_id, w.owner_institution_id, w.purpose, w.kek_id, w.kek_version, w.wrap_nonce, w.wrapped_key
			  FROM wrapped_deks w JOIN raw_document_materials r ON r.dek_id = w.dek_id
			 WHERE r.material_id = $1`, id).
			Scan(&w.DEKID, &w.OwnerInstitutionID, &purpose, &w.KEKID, &w.KEKVersion, &w.WrapNonce, &w.WrappedKey)
	}

	e.toPurgePending(t, id)
	if err := e.materials.Purge(context.Background(), e.tenantID, id, uuid.NewString()); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if err := read(); err != nil {
		t.Fatalf("read key: %v", err)
	}
	w.Purpose = keyprovider.KEKPurpose(purpose)

	authz := e.serviceAuthz()
	authz.TenantID, authz.ObjectType, authz.ObjectID = e.tenantID.String(), "raw_document_material", id.String()
	if _, err := e.keys.UnwrapDEK(context.Background(), w, authz); err == nil {
		t.Fatal("the destroyed key still unwrapped; the backup of the blob would be readable")
	}
	if len(backup) == 0 {
		t.Fatal("the backup was empty; the test proved nothing")
	}
}

// flakyBlobs fails deletes until told to stop.
type flakyBlobs struct {
	*blob.FS
	failDeletes bool
}

func (f *flakyBlobs) Delete(ctx context.Context, ref string) error {
	if f.failDeletes {
		return errors.New("object store unavailable")
	}
	return f.FS.Delete(ctx, ref)
}

// T-EN-08 (F39): a purge whose blob delete fails stays PURGE_PENDING and is
// retried, rather than claiming the material is gone.
func TestAFailedBlobDeleteLeavesMaterialPendingAndRetries(t *testing.T) {
	e := newEnv(t)
	flaky := &flakyBlobs{FS: e.blobs, failDeletes: true}
	materials, err := ovd.NewMaterials(e.applier, e.app, e.keys, e.digests, flaky, "svc_ovd")
	if err != nil {
		t.Fatalf("NewMaterials: %v", err)
	}

	id, err := materials.Stage(context.Background(), ovd.StageRequest{
		TenantID: e.tenantID, InstitutionID: e.instID, SessionID: e.sessionID,
		ContentType: "application/pdf", Content: strings.NewReader("to be purged"), CommandID: uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if err := materials.SchedulePurge(context.Background(), e.tenantID, id, uuid.NewString()); err != nil {
		t.Fatalf("SchedulePurge: %v", err)
	}

	if err := materials.Purge(context.Background(), e.tenantID, id, uuid.NewString()); err == nil {
		t.Fatal("a purge whose blob delete failed reported success")
	}
	state, attempts := e.materialState(t, id)
	if state != "PURGE_PENDING" || attempts != 1 {
		t.Fatalf("after a failed delete the material is %s with %d attempts, want PURGE_PENDING and 1", state, attempts)
	}

	// The key must not have been destroyed while the bytes still exist.
	var destroyed bool
	if err := e.app.QueryRow(context.Background(), `
		SELECT w.destroyed_at IS NOT NULL FROM wrapped_deks w
		  JOIN raw_document_materials r ON r.dek_id = w.dek_id WHERE r.material_id = $1`, id).Scan(&destroyed); err != nil {
		t.Fatalf("read key: %v", err)
	}
	if destroyed {
		t.Fatal("the key was destroyed although the blob delete failed")
	}

	flaky.failDeletes = false
	if err := materials.Purge(context.Background(), e.tenantID, id, uuid.NewString()); err != nil {
		t.Fatalf("retried Purge: %v", err)
	}
	if state, _ := e.materialState(t, id); state != "PURGED" {
		t.Fatalf("the retried purge left the material %s", state)
	}
}

func TestOnlyScheduledMaterialIsPurged(t *testing.T) {
	e := newEnv(t)
	id := e.stage(t, []byte("still in use"))

	err := e.materials.Purge(context.Background(), e.tenantID, id, uuid.NewString())
	if !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("purging unscheduled material gave %v, want PRECONDITION_FAILED", err)
	}
	if files := e.blobFiles(t); len(files) != 1 {
		t.Fatal("an unscheduled purge deleted the blob")
	}
}

func TestMaterialOnLegalHoldCannotBeScheduledForPurge(t *testing.T) {
	e := newEnv(t)
	id := e.stage(t, []byte("evidence in a dispute"))
	if err := e.materials.Retain(context.Background(), e.tenantID, id, uuid.NewString()); err != nil {
		t.Fatalf("Retain: %v", err)
	}
	if _, err := applier.Apply(context.Background(), e.applier, applier.Change[ovd.MaterialState]{
		Machine: ovd.MaterialMachine, Table: "raw_document_materials", IDColumn: "material_id",
		ID: id, TenantID: e.tenantID, Columns: map[string]any{"legal_hold_ref": "CASE-2026-01"},
		Command: applier.Command{Trigger: ovd.TriggerPlaceHold,
			Actor: applier.Actor{Kind: fsm.ActorInstitution, ID: "prin_admin"}, CommandID: uuid.NewString()},
	}); err != nil {
		t.Fatalf("place hold: %v", err)
	}

	err := e.materials.SchedulePurge(context.Background(), e.tenantID, id, uuid.NewString())
	if !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("scheduling a held material for purge gave %v, want ILLEGAL_TRANSITION", err)
	}
}

// ---------------------------------------------------------------- records

func (e *env) trustIssuer(t *testing.T, iss issuer) {
	t.Helper()
	if _, err := e.migrator.Exec(context.Background(), `
		INSERT INTO document_issuer_keys (key_id, document_issuer_id, algorithm, public_key, state, environment)
		VALUES ($1,$2,'Ed25519',$3,'ACTIVE','dev') ON CONFLICT (key_id) DO NOTHING`,
		iss.key.KeyID, iss.key.IssuerID, []byte(iss.key.Public)); err != nil {
		t.Fatalf("seed trust list: %v", err)
	}
}

func (e *env) receive(t *testing.T, iss issuer, c ovd.Claims) uuid.UUID {
	t.Helper()
	id, err := e.records.Receive(context.Background(), ovd.ReceiveRequest{
		TenantID: e.tenantID, InstitutionID: e.instID, SessionID: e.sessionID,
		SourceRef: "src-" + uuid.NewString(), SourceProviderClass: verification.ClassStandIn,
		DocumentIssuerID: iss.key.IssuerID, Document: iss.sign(t, c), CommandID: uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("Receive: %v", err)
	}
	return id
}

func TestAReceivedDocumentStoresNoClaimValueInTheClear(t *testing.T) {
	e := newEnv(t)
	iss := newIssuer(t, "issuer-"+uuid.NewString()[:8], "dev")
	id := e.receive(t, iss, claims(future()))

	var (
		state, masked string
		index         []byte
		ct            []byte
		names         []string
	)
	if err := e.app.QueryRow(context.Background(), `
		SELECT state, document_number_masked, document_number_index, normalised_claims_ct, claim_names
		  FROM ovd_records WHERE ovd_id = $1`, id).Scan(&state, &masked, &index, &ct, &names); err != nil {
		t.Fatalf("read record: %v", err)
	}
	if state != "RECEIVED" {
		t.Fatalf("a received document is %s", state)
	}
	if bytes.Contains(ct, []byte("DOC-TEST-9A7Q")) || bytes.Contains(ct, []byte("fx-test-subject")) {
		t.Fatal("the claims envelope contains a claim value in the clear")
	}
	if masked != "9A7Q" {
		t.Fatalf("masked number is %q, want the last four characters", masked)
	}
	if len(index) != 32 {
		t.Fatal("no document number index was stored")
	}
	for _, n := range names {
		if strings.Contains(n, "DOC-") {
			t.Fatalf("claim names carry a value: %v", names)
		}
	}

	got, err := e.records.ReadClaims(context.Background(), e.tenantID, id, e.serviceAuthz())
	if err != nil {
		t.Fatalf("ReadClaims: %v", err)
	}
	if got.DocumentNumber != "DOC-TEST-9A7Q" {
		t.Fatalf("claims did not round-trip: %+v", got)
	}
}

func TestTheDocumentNumberIndexIsNotComparableAcrossInstitutions(t *testing.T) {
	// The same document at two banks must not produce a value they could join
	// their tables on.
	a := newEnv(t)
	b := newEnv(t)
	iss := newIssuer(t, "issuer-"+uuid.NewString()[:8], "dev")

	idA := a.receive(t, iss, claims(future()))
	idB := b.receive(t, iss, claims(future()))

	var indexA, indexB []byte
	if err := a.app.QueryRow(context.Background(), `SELECT document_number_index FROM ovd_records WHERE ovd_id = $1`, idA).Scan(&indexA); err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := b.app.QueryRow(context.Background(), `SELECT document_number_index FROM ovd_records WHERE ovd_id = $1`, idB).Scan(&indexB); err != nil {
		t.Fatalf("read: %v", err)
	}
	if bytes.Equal(indexA, indexB) {
		t.Fatal("two institutions produced the same index for one document number")
	}
}

func TestReceivingTheSameDocumentTwiceCreatesOneRecord(t *testing.T) {
	e := newEnv(t)
	iss := newIssuer(t, "issuer-"+uuid.NewString()[:8], "dev")
	req := ovd.ReceiveRequest{
		TenantID: e.tenantID, InstitutionID: e.instID, SessionID: e.sessionID,
		SourceRef: "src-fixed", SourceProviderClass: verification.ClassStandIn,
		DocumentIssuerID: iss.key.IssuerID, Document: iss.sign(t, claims(future())), CommandID: uuid.NewString(),
	}

	first, err := e.records.Receive(context.Background(), req)
	if err != nil {
		t.Fatalf("Receive: %v", err)
	}
	second, err := e.records.Receive(context.Background(), req)
	if err != nil {
		t.Fatalf("replayed Receive: %v", err)
	}
	if first != second {
		t.Fatal("a replayed receipt created a second record")
	}
}

func TestPurgingBytesDoesNotChangeTheVerificationRecord(t *testing.T) {
	// Story S7: the institution still verified the document after the scan is
	// gone.
	e := newEnv(t)
	iss := newIssuer(t, "issuer-"+uuid.NewString()[:8], "dev")
	id := e.receive(t, iss, claims(future()))
	ctx := context.Background()

	for _, step := range []func() error{
		func() error { return e.records.StartVerification(ctx, e.tenantID, id, uuid.NewString()) },
		func() error { return e.records.MarkVerified(ctx, e.tenantID, id, uuid.NewString()) },
	} {
		if err := step(); err != nil {
			t.Fatalf("advance record: %v", err)
		}
	}

	var materialID uuid.UUID
	if err := e.app.QueryRow(ctx, `SELECT material_id FROM ovd_records WHERE ovd_id = $1`, id).Scan(&materialID); err != nil {
		t.Fatalf("read: %v", err)
	}
	e.toPurgePending(t, materialID)
	if err := e.materials.Purge(ctx, e.tenantID, materialID, uuid.NewString()); err != nil {
		t.Fatalf("Purge: %v", err)
	}

	var (
		state    string
		verified *time.Time
	)
	if err := e.app.QueryRow(ctx, `SELECT state, verified_at FROM ovd_records WHERE ovd_id = $1`, id).Scan(&state, &verified); err != nil {
		t.Fatalf("read: %v", err)
	}
	if state != "VERIFIED" || verified == nil {
		t.Fatalf("after purging its bytes the record is %s (verified_at %v)", state, verified)
	}

	// And its claims are still readable, because they live in their own envelope.
	if _, err := e.records.ReadClaims(ctx, e.tenantID, id, e.serviceAuthz()); err != nil {
		t.Fatalf("claims unreadable after the raw bytes were purged: %v", err)
	}
}

// ---------------------------------------------------------------- providers

func (e *env) request(ovdID uuid.UUID, typ verification.EvidenceType) verification.ProviderRequest {
	return verification.ProviderRequest{
		TenantID: e.tenantID, InstitutionID: e.instID, SessionID: e.sessionID,
		CheckID: uuid.Must(uuid.NewV7()), CheckType: typ, SubjectRef: ovdID.String(), AttemptNo: 1,
	}
}

func TestDocumentProvidersProduceTheExpectedFindings(t *testing.T) {
	e := newEnv(t)
	iss := newIssuer(t, "issuer-"+uuid.NewString()[:8], "dev")
	e.trustIssuer(t, iss)

	sdv, err := ovd.NewSourceDocumentVerifier(ovd.NewPGTrustList(e.app), "dev")
	if err != nil {
		t.Fatalf("NewSourceDocumentVerifier: %v", err)
	}
	sig, err := ovd.NewSignatureProvider(e.app, e.materials, sdv, "svc_checks")
	if err != nil {
		t.Fatalf("NewSignatureProvider: %v", err)
	}
	exp, err := ovd.NewExpiryProvider(e.app)
	if err != nil {
		t.Fatalf("NewExpiryProvider: %v", err)
	}
	integ, err := ovd.NewIntegrityProvider(e.app, e.records, "svc_checks")
	if err != nil {
		t.Fatalf("NewIntegrityProvider: %v", err)
	}

	valid := e.receive(t, iss, claims(future()))
	expired := e.receive(t, iss, claims(time.Now().UTC().AddDate(0, 0, -10).Format("2006-01-02")))

	cases := []struct {
		name     string
		provider verification.Provider
		ovdID    uuid.UUID
		typ      verification.EvidenceType
		want     verification.Result
		reason   string
	}{
		{"valid signature", sig, valid, verification.EvidenceDocumentSourceSignature, verification.ResultPass, ""},
		{"valid integrity", integ, valid, verification.EvidenceDocumentIntegrity, verification.ResultPass, ""},
		{"valid expiry", exp, valid, verification.EvidenceDocumentExpiry, verification.ResultPass, ""},
		{"expired document", exp, expired, verification.EvidenceDocumentExpiry, verification.ResultFail, ovd.ReasonDocExpired},
		{"expired but genuinely signed", sig, expired, verification.EvidenceDocumentSourceSignature, verification.ResultPass, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := tc.provider.Evaluate(context.Background(), e.request(tc.ovdID, tc.typ))
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			if f.Result != tc.want {
				t.Fatalf("got %s %v, want %s", f.Result, f.ReasonCodes, tc.want)
			}
			if tc.reason != "" && (len(f.ReasonCodes) == 0 || f.ReasonCodes[0] != tc.reason) {
				t.Fatalf("got reasons %v, want %s", f.ReasonCodes, tc.reason)
			}
			// Provenance flows from the source: checks on a stand-in document
			// are stand-in evidence, whatever rule produced them.
			if f.Provenance.ProviderClass != verification.ClassStandIn {
				t.Fatalf("a check on a stand-in document has class %s", f.Provenance.ProviderClass)
			}
			if err := f.Provenance.Validate(tc.typ); err != nil {
				t.Fatalf("incomplete provenance: %v", err)
			}
		})
	}
}

func TestAnUntrustedIssuersDocumentFailsTheSignatureCheck(t *testing.T) {
	e := newEnv(t)
	iss := newIssuer(t, "issuer-"+uuid.NewString()[:8], "dev") // never added to the trust list

	sdv, err := ovd.NewSourceDocumentVerifier(ovd.NewPGTrustList(e.app), "dev")
	if err != nil {
		t.Fatalf("NewSourceDocumentVerifier: %v", err)
	}
	sig, err := ovd.NewSignatureProvider(e.app, e.materials, sdv, "svc_checks")
	if err != nil {
		t.Fatalf("NewSignatureProvider: %v", err)
	}

	id := e.receive(t, iss, claims(future()))
	f, err := sig.Evaluate(context.Background(), e.request(id, verification.EvidenceDocumentSourceSignature))
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if f.Result != verification.ResultFail || f.ReasonCodes[0] != ovd.ReasonDocIssuerUntrusted {
		t.Fatalf("got %s %v, want FAIL(DOC_ISSUER_UNTRUSTED)", f.Result, f.ReasonCodes)
	}
}

func TestTheRuntimeRoleCannotEditTheTrustList(t *testing.T) {
	// Which issuers are trusted is governance, not something the service that
	// consumes the list gets to change.
	e := newEnv(t)
	_, err := e.app.Exec(context.Background(), `
		INSERT INTO document_issuer_keys (key_id, document_issuer_id, algorithm, public_key, state, environment)
		VALUES ('forged', 'forged', 'Ed25519', $1, 'ACTIVE', 'prod')`, make([]byte, 32))
	if err == nil {
		t.Fatal("the runtime role added a key to the document issuer trust list")
	}
	if _, err := e.app.Exec(context.Background(), `UPDATE document_issuer_keys SET state = 'ACTIVE'`); err == nil {
		t.Fatal("the runtime role modified the trust list")
	}
}
