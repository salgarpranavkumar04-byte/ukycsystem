//go:build dev

// Package devwiring adds the stand-in providers to a gateway service. It
// exists only under the dev build tag, for cmd/api-gateway-dev and for tests
// that run the assembled gateway; cmd/api-gateway never imports it.
package devwiring

import (
	"os"

	"context"
	"fmt"
	"ukyc/services/api-gateway/internal/institution"

	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/providers/standin"
	"ukyc/services/api-gateway/internal/service"
)

// Extend adds the stand-in evidence providers, their routes, the stand-in
// document source, the stand-in template extractor, which enrolls holder
// references at initial KYC, and the stand-in presence provider, which
// evaluates transfer-time captures. The stand-ins refuse to build unless the
// environment is dev.
func Extend(_ context.Context, _ *pgxpool.Pool, s *service.Settings) error {
	set, err := standin.All(s.Env, verification.ThresholdsV0)
	if err != nil {
		return err
	}
	routes := map[verification.EvidenceType]string{
		verification.EvidenceLiveness:           standin.LivenessID,
		verification.EvidenceIdentityMatch:      standin.MatchID,
		verification.EvidenceBiometricAuth:      standin.BiometricAuthID,
		verification.EvidenceSanctionsScreening: standin.ScreeningID,
	}
	if s.Routes == nil {
		s.Routes = map[verification.EvidenceType]string{}
	}
	for typ, id := range routes {
		p, ok := set[id]
		if !ok {
			return fmt.Errorf("devwiring: stand-in %s is missing", id)
		}
		s.Providers = append(s.Providers, p)
		s.Routes[typ] = id
	}
	source, err := standin.NewDocumentSource(s.Env)
	if err != nil {
		return err
	}
	s.Source = source
	if s.Templates, err = standin.NewTemplateExtractor(s.Env); err != nil {
		return err
	}
	// Transfer-time capture evaluation: liveness for a presentation and the
	// 1:1 holder match. The liveness engine's adapter replaces it in P1.12.
	s.Presence, err = standin.NewPresence(s.Env, verification.ThresholdsV0)
	if err != nil {
		return err
	}
	// Institution custody (Phase 2B): INSTITUTION_CUSTODY=1 gives each
	// institution its own in-memory store, and reuse a stand-in fresh presence
	// check. The mock's release code must be told the platform's
	// presentation_binding key before a release will verify.
	// INSTITUTION_NODES_PKI puts them in real nodes instead (gateway.build).
	if os.Getenv("INSTITUTION_CUSTODY") == "1" && s.Institutions == nil {
		s.Institutions = institution.NewMock(institution.AuthorizationKey{})
	}
	if s.Institutions != nil {
		s.ReusePresence = standin.ReusePresence{}
	}
	return nil
}

// SeedIssuerSQL registers the stand-in document issuer's public key in the
// DOCUMENT_ISSUER trust list as a dev key. Arguments: key id, issuer id, key.
//
// The trust list is governance, so this runs as the migrator role. The key's
// seed is published in the stand-in's source, which is why the row is tagged
// dev and a verifier in any other environment ignores it.
const SeedIssuerSQL = `
	INSERT INTO document_issuer_keys (key_id, document_issuer_id, algorithm, public_key, state, environment)
	VALUES ($1, $2, 'Ed25519', $3, 'ACTIVE', 'dev') ON CONFLICT (key_id) DO NOTHING`

// IssuerArgs are SeedIssuerSQL's arguments.
func IssuerArgs() ([]any, error) {
	source, err := standin.NewDocumentSource("dev")
	if err != nil {
		return nil, err
	}
	key := source.IssuerKey()
	return []any{key.KeyID, standin.DocumentIssuerID, []byte(key.Public)}, nil
}
