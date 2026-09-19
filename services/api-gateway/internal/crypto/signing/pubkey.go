package signing

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math/big"
)

// ErrWeakPublicKey means a public key could let anyone sign as it.
var ErrWeakPublicKey = errors.New("signing: not a sound Ed25519 public key")

// fieldP is the Curve25519 field prime, 2^255 − 19.
var fieldP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

// probe is a fixed X25519 scalar. Any works: clamping makes it a multiple of
// the cofactor, which is what sends a small-order point to zero.
var probe, _ = ecdh.X25519().NewPrivateKey([]byte("ukyc small-order public-key probe"[:32]))

// CheckPublicKey refuses a public key no one should be allowed to register:
// the wrong length, a non-canonical encoding, or a point of small order.
//
// Signature verification alone does not catch these. Under the identity point
// — 01 followed by 31 zero bytes — one fixed signature verifies for every
// message, so a registry that accepted it as an institution's admin key would
// accept anyone's co-signature in that institution's name. Every key that
// enters the trust registry passes through here.
//
// The check maps the key's Edwards y to its Montgomery u = (1+y)/(1−y) and asks
// X25519 to multiply it by a cofactor multiple: a small-order point, and only
// such a point, gives zero, which crypto/ecdh reports as an error.
func CheckPublicKey(public []byte) error {
	if len(public) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: %d bytes, want %d", ErrWeakPublicKey, len(public), ed25519.PublicKeySize)
	}
	// y is the little-endian encoding without the top bit, which holds x's sign.
	be := make([]byte, 32)
	for i := range 32 {
		be[31-i] = public[i]
	}
	be[0] &= 0x7f
	y := new(big.Int).SetBytes(be)
	if y.Cmp(fieldP) >= 0 {
		return fmt.Errorf("%w: non-canonical encoding", ErrWeakPublicKey)
	}
	one := big.NewInt(1)
	den := new(big.Int).Mod(new(big.Int).Sub(one, y), fieldP)
	if den.Sign() == 0 {
		return fmt.Errorf("%w: the identity point", ErrWeakPublicKey)
	}
	u := new(big.Int).Mod(new(big.Int).Add(one, y), fieldP)
	u.Mul(u, new(big.Int).ModInverse(den, fieldP)).Mod(u, fieldP)
	uLE := make([]byte, 32)
	ub := u.Bytes()
	for i := range ub {
		uLE[i] = ub[len(ub)-1-i]
	}
	peer, err := ecdh.X25519().NewPublicKey(uLE)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrWeakPublicKey, err)
	}
	if _, err := probe.ECDH(peer); err != nil {
		return fmt.Errorf("%w: a point of small order", ErrWeakPublicKey)
	}
	return nil
}
