package applier

// Purposes for the keyed digests a transition writes. They are the purpose
// names internal/crypto/digest keys, kept here as constants so call sites in
// this package do not depend on that package's spelling.
const (
	PurposeEvent = "event"
	PurposeAudit = "audit"
)

// Keys supplies the keyed digests the event and audit rows carry.
//
// A port, not an implementation: internal/crypto/digest provides the Keyring
// that satisfies it, and nothing in this package reads key material. Story
// P1.2/S5 supplies the rotation and custody around it without the applier
// changing.
type Keys interface {
	// HMAC returns the keyed digest of canonical bytes and the version of the
	// key that produced it, so a later rotation stays verifiable.
	HMAC(purpose string, canonical []byte) (digest []byte, version int, err error)
}
