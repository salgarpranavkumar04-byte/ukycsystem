package verifier_test

import (
	"os/exec"
	"strings"
	"testing"
)

// T-SIG-16: the verifier runs on credential bytes, a snapshot and status-list
// bytes alone. depguard refuses a direct import of the domain or the
// database; this refuses one reached through any dependency.
func TestTheVerifierReachesNoDomainOrDatabase(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "ukyc/services/api-gateway/internal/verifier").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	deps := strings.Fields(string(out))
	if len(deps) < 10 {
		t.Fatalf("only %d dependencies listed; the check is not reading them", len(deps))
	}
	for _, d := range deps {
		for _, forbidden := range []string{
			"ukyc/services/api-gateway/internal/domain", "ukyc/services/api-gateway/internal/db",
			"ukyc/services/api-gateway/internal/kernel", "ukyc/services/api-gateway/internal/httpapi",
			"github.com/jackc/pgx", "github.com/redis/go-redis",
		} {
			if strings.HasPrefix(d, forbidden) {
				t.Errorf("the verifier depends on %s", d)
			}
		}
	}
}
