package reliance_test

import (
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/domain/reliance"
)

// A recording keyring: what the derivation asks of it is the derivation.
type recorder struct {
	purpose  string
	preimage string
}

func (r *recorder) HMAC(purpose string, data []byte) ([]byte, int, error) {
	r.purpose, r.preimage = purpose, string(data)
	return make([]byte, 32), 1, nil
}

// The reference's preimage is pinned, because a lineage reference outlives the
// code that made it: every link ever written holds one, and a derivation that
// quietly changes its domain tag or the order of its parts orphans all of them
// — the router would resolve nothing, and nothing would say why (§9.2).
func TestTheLineageReferenceIsDerivedFromExactlyThis(t *testing.T) {
	issuer := uuid.MustParse("11111111-1111-7111-8111-111111111111")
	lineage := uuid.MustParse("22222222-2222-7222-8222-222222222222")
	var r recorder
	if _, err := reliance.LineageRef(&r, issuer, lineage); err != nil {
		t.Fatal(err)
	}
	if want := "ukyc/reliance-lineage/v1|" + issuer.String() + "|" + lineage.String(); r.preimage != want {
		t.Errorf("preimage %q, want %q", r.preimage, want)
	}
	// The index key, which is the platform's own routing key: not the key that
	// opens a commitment, and not one an institution holds.
	if r.purpose != digest.PurposeIndex {
		t.Errorf("derived under %q, want %q", r.purpose, digest.PurposeIndex)
	}
}
