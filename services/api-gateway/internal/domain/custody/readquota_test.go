package custody_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/custody"
	"ukyc/services/api-gateway/internal/testenv"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v", err)
	}
}

// read records one reviewer opening one customer's file, the way an unwrap
// does.
func read(t *testing.T, sink *custody.UnwrapAudit, tenant uuid.UUID, principal, customer string) {
	t.Helper()
	must(t, sink.RecordUnwrap(context.Background(), keyprovider.UnwrapRecord{
		TenantID: tenant.String(), DEKID: "dek_" + customer, OwnerInstitutionID: "inst_01",
		KEKPurpose: keyprovider.PurposePII, PurposeOfUse: keyprovider.UseCDDReview,
		Principal: principal, PrincipalKind: keyprovider.KindInstitution, InstitutionID: "inst_01",
		ObjectType: "identity_block", ObjectID: customer, BasisRef: "ses_01",
		RequestID: uuid.NewString(), Outcome: keyprovider.OutcomeSuccess, At: time.Now().UTC(),
	}))
}

// TH-21: the quota counts customers, not reads.
//
// A reviewer working one case opens the same file many times and must not be
// cut off for it. A reviewer opening a second and third customer has done
// something categorically different, and that is what the ceiling is for.
func TestAQuotaCountsCustomersNotReads(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	sink, err := custody.NewUnwrapAudit(s.App)
	must(t, err)
	q, err := custody.NewReadQuota(s.Pool, 2, time.Hour)
	must(t, err)

	reviewer := "prin_reviewer_" + uuid.NewString()[:8]
	alice := "block_" + uuid.NewString()

	// One customer, read five times. Still one customer.
	for range 5 {
		read(t, sink, s.Platform, reviewer, alice)
	}
	allowed, err := q.Allow(ctx, s.Platform.String(), reviewer, keyprovider.UseCDDReview)
	must(t, err)
	if !allowed {
		t.Fatal("a reviewer working one case was stopped by a quota of two customers")
	}

	// A second customer takes them to the ceiling.
	read(t, sink, s.Platform, reviewer, "block_"+uuid.NewString())
	allowed, err = q.Allow(ctx, s.Platform.String(), reviewer, keyprovider.UseCDDReview)
	must(t, err)
	if allowed {
		t.Fatal("a reviewer at a quota of two customers was allowed a third")
	}
}

// One reviewer's allowance is not another's.
func TestAQuotaIsPerReviewer(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	sink, err := custody.NewUnwrapAudit(s.App)
	must(t, err)
	q, err := custody.NewReadQuota(s.Pool, 1, time.Hour)
	must(t, err)

	busy := "prin_busy_" + uuid.NewString()[:8]
	idle := "prin_idle_" + uuid.NewString()[:8]
	read(t, sink, s.Platform, busy, "block_"+uuid.NewString())

	if allowed, err := q.Allow(ctx, s.Platform.String(), busy, keyprovider.UseCDDReview); err != nil || allowed {
		t.Fatalf("the busy reviewer was allowed past their quota: %v %v", allowed, err)
	}
	if allowed, err := q.Allow(ctx, s.Platform.String(), idle, keyprovider.UseCDDReview); err != nil || !allowed {
		t.Fatalf("a reviewer who has read nothing was refused: %v %v", allowed, err)
	}
}

// A quota that would stop every read, or count over no time at all, is a
// configuration mistake rather than a strict policy.
func TestAnImpossibleQuotaIsRefused(t *testing.T) {
	s := testenv.New(t)
	if _, err := custody.NewReadQuota(s.Pool, 0, time.Hour); err == nil {
		t.Fatal("a quota of zero was accepted")
	}
	if _, err := custody.NewReadQuota(s.Pool, 5, 0); err == nil {
		t.Fatal("a quota with no window was accepted")
	}
	if _, err := custody.NewReadQuota(nil, 5, time.Hour); err == nil {
		t.Fatal("a quota with nothing to count from was accepted")
	}
}
