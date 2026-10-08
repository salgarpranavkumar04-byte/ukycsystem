package service

import (
	"fmt"
	"strings"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
)

// keyProvider chooses where key-encryption keys live (P2.1).
//
// Setting BAO_ADDR moves custody into OpenBao Transit: the KEK is never read,
// wrapping and unwrapping are operations OpenBao performs, and a dump of this
// machine yields nothing that opens a customer's claims. Without it the
// development keyring of files under SECRETS_PATH is used, which refuses to
// run with ENV=prod.
//
// Both go through the same authorization, rate limit, reviewer read quota and
// audit — see keyprovider/guard.go. The choice is where the key lives, and
// nothing else.
func (s Settings) keyProvider(sink keyprovider.AuditSink, quota keyprovider.ReadQuota) (keyprovider.KeyProvider, error) {
	if strings.TrimSpace(s.BaoAddress) == "" {
		if strings.EqualFold(strings.TrimSpace(s.Env), "prod") {
			// Belt and braces: NewLocalKeyring refuses this too, and a
			// production gateway silently falling back to files would be the
			// worst possible outcome of a missing variable.
			return nil, fmt.Errorf("service: ENV=prod requires BAO_ADDR; the local keyring is for development")
		}
		return keyprovider.NewLocalKeyring(s.SecretsPath, s.Env, sink, keyprovider.WithReadQuota(quota))
	}
	return keyprovider.NewTransit(keyprovider.TransitConfig{
		Address:   s.BaoAddress,
		Token:     s.BaoToken,
		Mount:     s.BaoMount,
		Prefix:    s.BaoPrefix,
		Env:       s.Env,
		Audit:     sink,
		ReadQuota: quota,
	})
}
