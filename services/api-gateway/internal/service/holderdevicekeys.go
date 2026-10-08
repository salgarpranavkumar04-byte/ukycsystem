package service

import (
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/devicekey"
	"ukyc/services/api-gateway/internal/domain/holderdevice"
	"ukyc/services/api-gateway/internal/kernel/applier"
)

// deviceKeys builds the holder device-key store, or nil when this deployment
// does not offer them (P2.4).
//
// WebAuthn is bound to an origin and a relying-party id, and there is no
// sensible default for either: a passkey registered against a guessed origin is
// one no browser will ever use. So the feature is off until
// HOLDER_ORIGIN and HOLDER_RP_ID are set, and the four device routes answer
// DEPENDENCY_UNAVAILABLE until then rather than pretending.
func (s Settings) deviceKeys(app *applier.Applier, pool *pgxpool.Pool, platform uuid.UUID) (*holderdevice.Keys, error) {
	if strings.TrimSpace(s.HolderRPID) == "" || len(s.HolderOrigins) == 0 {
		return nil, nil
	}
	adapter, err := devicekey.New(devicekey.Config{
		Relying: devicekey.Relying{
			DisplayName: "uKYC",
			ID:          s.HolderRPID,
			Origins:     s.HolderOrigins,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("service: holder device keys: %w", err)
	}
	keys, err := holderdevice.New(app, pool, adapter, platform)
	if err != nil {
		return nil, fmt.Errorf("service: holder device keys: %w", err)
	}
	return keys, nil
}
