package keyprovider_test

import (
	"context"
	"errors"
	"testing"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
)

// TH-21: a reviewer's allowance of customers, enforced where every read path
// passes rather than at the routes that read claims today.

type stubQuota struct {
	allow bool
	err   error
	asked []string
}

func (q *stubQuota) Allow(_ context.Context, tenantID, principal string, _ keyprovider.PurposeOfUse) (bool, error) {
	q.asked = append(q.asked, tenantID+"/"+principal)
	return q.allow, q.err
}

func wrapped(t *testing.T, p *keyprovider.LocalKeyringProvider) keyprovider.WrappedDEK {
	t.Helper()
	w, err := p.WrapDEK(context.Background(), institution, keyprovider.PurposePII, "dek_01", dek(t))
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	return w
}

// A reviewer over their allowance is refused, and the refusal is recorded.
func TestAReviewerOverTheirQuotaIsRefused(t *testing.T) {
	q := &stubQuota{allow: false}
	p, audit, _ := newProvider(t, keyprovider.WithReadQuota(q))
	w := wrapped(t, p)

	_, err := p.UnwrapDEK(context.Background(), w, authz(keyprovider.UseCDDReview, keyprovider.KindInstitution))
	if !errors.Is(err, keyprovider.ErrReadQuotaExceeded) {
		t.Fatalf("got %v, want the read quota to refuse", err)
	}
	if len(audit.records) != 1 || audit.records[0].ReasonCode != keyprovider.ReasonReadQuotaExceeded {
		t.Fatalf("the refusal was not recorded as one: %+v", audit.records)
	}
}

// Under the allowance the read proceeds, and the quota was asked about the
// right reviewer in the right tenant.
func TestAReviewerUnderTheirQuotaReads(t *testing.T) {
	q := &stubQuota{allow: true}
	p, _, _ := newProvider(t, keyprovider.WithReadQuota(q))
	w := wrapped(t, p)

	if _, err := p.UnwrapDEK(context.Background(), w, authz(keyprovider.UseCDDReview, keyprovider.KindInstitution)); err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if len(q.asked) != 1 || q.asked[0] != "tnt_01/prin_01" {
		t.Fatalf("the quota was asked about %v", q.asked)
	}
}

// A quota that cannot be counted refuses the read. A control that opens when
// its store is unreachable is a control an attacker can turn off by reaching
// for the store, and the audit write already fails closed for the same reason.
func TestAQuotaThatCannotBeCountedRefuses(t *testing.T) {
	q := &stubQuota{allow: true, err: errors.New("the database is away")}
	p, audit, _ := newProvider(t, keyprovider.WithReadQuota(q))
	w := wrapped(t, p)

	if _, err := p.UnwrapDEK(context.Background(), w, authz(keyprovider.UseCDDReview, keyprovider.KindInstitution)); err == nil {
		t.Fatal("a read proceeded while the quota could not be counted")
	}
	if len(audit.records) != 1 || audit.records[0].ReasonCode != keyprovider.ReasonQuotaUnavailable {
		t.Fatalf("the refusal was not recorded as one: %+v", audit.records)
	}
}

// Machine paths are not quotaed: there is no person behind them to protect, and
// holding up verification because a service read a lot today would be an
// outage dressed as a privacy control.
func TestAMachinePathIsNotQuotaed(t *testing.T) {
	q := &stubQuota{allow: false}
	p, _, _ := newProvider(t, keyprovider.WithReadQuota(q))
	w := wrapped(t, p)

	if _, err := p.UnwrapDEK(context.Background(), w,
		authz(keyprovider.UseVerificationProcessing, keyprovider.KindService)); err != nil {
		t.Fatalf("a machine read was refused by a reviewer's quota: %v", err)
	}
	if len(q.asked) != 0 {
		t.Fatalf("the quota was consulted for a machine path: %v", q.asked)
	}
}
