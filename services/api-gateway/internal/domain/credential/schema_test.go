package credential_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/testenv"
)

func constraintOf(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.ConstraintName
	}
	return ""
}

// T-SM-11 (invariant I1, 11 §33 K1 and K2): no credential row exists except
// as the completion of an issuance job holding exactly its signed bytes,
// signature and receipt; and once written, only its status moves.
func TestACredentialExistsOnlyAsAReceiptedJob(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	tn := s.Tenant(t)
	session, block := s.Verified(t, tn, "t-sm-11-"+uuid.NewString()[:8])

	signed := []byte(`{"ctx":"ukyc/credential/v1","run":"` + uuid.NewString() + `"}`)
	digest := sha256.Sum256(signed)
	job, credential := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	list := "sl-test-" + uuid.NewString()[:8]
	insertJob := func(state string) {
		t.Helper()
		_, err := s.Pool.Exec(ctx, `
			INSERT INTO issuance_jobs (issuance_job_id, tenant_id, institution_id, block_id, block_version, session_id, decision_id,
				policy_version, state, credential_id, lineage_id, key_id, signing_object, credential_digest, status_list_id,
				status_index, valid_until, signature)
			VALUES ($1,$2,$3,$4,1,$5,$6,'policy-v1.0.0',$7,$8,$9,'bank.credential_signing.v1',$10,$11,$13,7,
				now() + interval '1 year', $12)`,
			job, tn.ID, tn.InstitutionID, block, session, uuid.New(), state, credential, uuid.New(), signed, digest[:], make([]byte, 64), list)
		if err != nil {
			t.Fatalf("insert job: %v", err)
		}
	}
	// holder, when given, is the reference the credential claims to be bound to.
	insertCredential := func(jobID uuid.UUID, bytes []byte, holder ...uuid.UUID) error {
		var ref any
		if len(holder) > 0 {
			ref = holder[0]
		}
		_, err := s.Pool.Exec(ctx, `
			INSERT INTO credentials (credential_id, tenant_id, institution_id, issuance_job_id, lineage_id, block_id, block_version,
				session_id, decision_id, policy_version, signed_bytes, signature, receipt, credential_digest, key_id, receipt_log_seq,
				status_list_id, status_index, valid_until, state, holder_reference_id)
			VALUES ($1,$2,$3,$4,$5,$6,1,$7,$8,'policy-v1.0.0',$9,$10,'{"sig":"x"}',$11,'bank.credential_signing.v1',42,$12,7,
				now() + interval '1 year','ACTIVE',$13)`,
			credential, tn.ID, tn.InstitutionID, jobID, uuid.New(), block, session, uuid.New(), bytes, make([]byte, 64), digest[:], list, ref)
		return err
	}

	if err := insertCredential(uuid.New(), signed); constraintOf(err) != "credentials_from_a_receipted_job" {
		t.Fatalf("a credential with no issuance job: %v", err)
	}
	insertJob("SIGNATURE_PENDING")
	if err := insertCredential(job, signed); constraintOf(err) != "credentials_from_a_receipted_job" {
		t.Fatalf("a credential whose job has no receipt yet: %v", err)
	}
	if _, err := s.Pool.Exec(ctx, `UPDATE issuance_jobs SET state = 'RECEIPT_PENDING' WHERE issuance_job_id = $1`, job); err != nil {
		t.Fatal(err)
	}
	if err := insertCredential(job, []byte(`{"ctx":"something else"}`)); constraintOf(err) != "credentials_from_a_receipted_job" {
		t.Fatalf("a credential whose bytes are not its job's: %v", err)
	}
	if err := insertCredential(job, signed, uuid.New()); constraintOf(err) != "credentials_from_a_receipted_job" {
		t.Fatalf("a credential bound to a reference its job did not bind: %v", err)
	}
	if err := insertCredential(job, signed); err != nil {
		t.Fatalf("the job's own credential: %v", err)
	}

	for name, stmt := range map[string]string{
		"signed bytes": `UPDATE credentials SET signed_bytes = '\x00' WHERE credential_id = $1`,
		"receipt":      `UPDATE credentials SET receipt = '{}' WHERE credential_id = $1`,
		"validity":     `UPDATE credentials SET valid_until = now() WHERE credential_id = $1`,
	} {
		if _, err := s.Pool.Exec(ctx, stmt, credential); err == nil {
			t.Errorf("the credential's %s changed", name)
		}
	}
	if _, err := s.Pool.Exec(ctx, `UPDATE credentials SET state = 'SUSPENDED', version = version + 1 WHERE credential_id = $1`, credential); err != nil {
		t.Fatalf("the status projection could not move: %v", err)
	}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO credential_status_events (credential_id, seq, tenant_id, status, reason_code, actor_kind, actor_id)
		VALUES ($1, 1, $2, 'ACTIVE', 'ISSUED', 'SERVICE', 'svc_test')`, credential, tn.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool.Exec(ctx, `UPDATE credential_status_events SET reason_code = 'REWRITTEN' WHERE credential_id = $1`, credential); err == nil {
		t.Error("a status event was rewritten")
	}
}

// One live attempt per block version and policy, and only one: two jobs racing
// for the same version would race for the same status index. A failed attempt
// is history rather than a bar — the issuer clears what stopped it and asks
// again (18 §D.2's retry row, migration 000035).
func TestOneLiveIssuanceAttemptPerBlockVersion(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	tn := s.Tenant(t)
	session, block := s.Verified(t, tn, "one-live-"+uuid.NewString()[:8])

	attempt := func(state, reason string) error {
		var failure any
		if reason != "" {
			failure = reason
		}
		_, err := s.Pool.Exec(ctx, `
			INSERT INTO issuance_jobs (issuance_job_id, tenant_id, institution_id, block_id, block_version, session_id,
				decision_id, policy_version, state, failure_reason)
			VALUES ($1,$2,$3,$4,1,$5,$6,'policy-v1.0.0',$7,$8)`,
			uuid.Must(uuid.NewV7()), tn.ID, tn.InstitutionID, block, session, uuid.New(), state, failure)
		return err
	}
	if err := attempt("REQUESTED", ""); err != nil {
		t.Fatalf("the first attempt: %v", err)
	}
	if err := attempt("REQUESTED", ""); constraintOf(err) != "issuance_jobs_one_per_block_version" {
		t.Fatalf("a second live attempt for one block version: %v", err)
	}
	// The attempt fails; the next one is allowed, and the failed one is still
	// there to say what was tried.
	if _, err := s.Pool.Exec(ctx, `
		UPDATE issuance_jobs SET state = 'FAILED', failure_reason = 'SIGNING_AGENT_REFUSED', version = version + 1
		 WHERE block_id = $1 AND state = 'REQUESTED'`, block); err != nil {
		t.Fatal(err)
	}
	if err := attempt("REQUESTED", ""); err != nil {
		t.Fatalf("a retry after a failed attempt: %v", err)
	}
	var attempts int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM issuance_jobs WHERE block_id = $1`, block).Scan(&attempts); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 {
		t.Errorf("the block version has %d attempts on record", attempts)
	}
}
