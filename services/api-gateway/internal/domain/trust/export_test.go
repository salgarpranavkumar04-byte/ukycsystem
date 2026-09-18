package trust

import "time"

// SetSignTimeout shortens the registry signer's deadline for a test.
func SetSignTimeout(d time.Duration) (restore func()) {
	old := signTimeout
	signTimeout = d
	return func() { signTimeout = old }
}
