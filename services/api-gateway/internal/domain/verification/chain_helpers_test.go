package verification_test

import (
	"testing"

	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/audit/audittest"
)

// readChain reads a fixture tenant's audit records back as verifiable links.
func readChain(t *testing.T, f *fixture) []audit.Link {
	t.Helper()
	return audittest.ReadChain(t, f.pool, f.tenantID)
}

// verifyTenantChain recomputes a fixture tenant's audit chain.
func verifyTenantChain(t *testing.T, f *fixture) error {
	t.Helper()
	return audittest.VerifyTenant(t, f.pool, f.tenantID)
}
