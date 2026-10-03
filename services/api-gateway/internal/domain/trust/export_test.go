package trust

import "time"

// SetSignTimeout shortens the registry signer's deadline for a test.
func SetSignTimeout(d time.Duration) (restore func()) {
	old := signTimeout
	signTimeout = d
	return func() { signTimeout = old }
}

// SetAfterKeysRead runs fn once, between an institution revocation reading
// the institution's keys and taking its locks.
func SetAfterKeysRead(fn func()) (restore func()) {
	old := afterKeysRead
	var once bool
	afterKeysRead = func() {
		if !once {
			once = true
			fn()
		}
	}
	return func() { afterKeysRead = old }
}

// SetAfterKeyMaterialChecked runs fn between a registration finding its key
// free and inserting it.
func SetAfterKeyMaterialChecked(fn func()) (restore func()) {
	old := afterKeyMaterialChecked
	afterKeyMaterialChecked = fn
	return func() { afterKeyMaterialChecked = old }
}
