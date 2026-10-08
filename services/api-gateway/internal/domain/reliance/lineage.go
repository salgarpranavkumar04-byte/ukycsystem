package reliance

import (
	"fmt"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/digest"
)

// The opaque lineage reference (§9.2).
//
// A link must name what it relies on without naming the issuer's block, its
// subject, or a credential a relier could compare with another relier's. So it
// names the lineage through a keyed digest: the relier stores it and cannot
// reverse it, two reliers of one lineage hold the same bytes but can neither
// see each other's rows nor ask anyone about them, and only the platform's
// router — which holds the key — can resolve it to the links it reaches.

// Digester is the platform's keyring, as the reference is derived with.
type Digester interface {
	HMAC(purpose string, data []byte) ([]byte, int, error)
}

// LineageRef is the opaque reference for one issuer's credential lineage.
func LineageRef(d Digester, issuerInstitutionID, lineageID uuid.UUID) ([]byte, error) {
	sum, _, err := d.HMAC(digest.PurposeIndex,
		[]byte("ukyc/reliance-lineage/v1|"+issuerInstitutionID.String()+"|"+lineageID.String()))
	if err != nil {
		return nil, fmt.Errorf("reliance: derive the lineage reference: %w", err)
	}
	return sum, nil
}
