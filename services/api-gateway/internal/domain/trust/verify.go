package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

// RegistryKeys resolves the registry_ops key an entry or checkpoint names, as
// it stood at a log position. RootedKeys derives it from the log's own root
// certifications against pinned roots; PinnedKeys is a fixed set, for a caller
// that holds the key out of band.
type RegistryKeys interface {
	RegistryOpsKey(keyID string, atSeq int64) (ed25519.PublicKey, bool)
}

// PinnedKeys is a fixed set of trusted registry_ops keys, valid at every
// position.
type PinnedKeys map[string]ed25519.PublicKey

// RegistryOpsKey implements RegistryKeys.
func (p PinnedKeys) RegistryOpsKey(keyID string, _ int64) (ed25519.PublicKey, bool) {
	k, ok := p[keyID]
	return k, ok
}

// Verification failures name the entry, so an operator can go straight to it.
var (
	ErrBodyAltered       = errors.New("trust: the entry body does not hash to its recorded digest")
	ErrChainBroken       = errors.New("trust: the entry does not chain from the one before it")
	ErrHashAltered       = errors.New("trust: the entry hash is not the hash of its contents")
	ErrUntrustedSigner   = errors.New("trust: the entry is signed by a key the verifier does not trust")
	ErrSignatureMismatch = errors.New("trust: the signature does not cover this entry")
	ErrForeignEntry      = errors.New("trust: the entry belongs to another registry")
)

// VerifyEntries recomputes a run of entries from the rows alone: each body's
// digest, each entry hash, the chain from prev (Genesis() for entry 1, or a head
// already trusted), and each registry_ops signature and what it covers.
//
// It trusts nothing the database says about itself. A rewrite that recomputed
// every hash still fails at the signatures; a rewrite that also held a
// registry_ops key still fails against a checkpoint taken before it.
func VerifyEntries(registryID string, prev []byte, entries []Entry, keys RegistryKeys) error {
	if keys == nil {
		return errors.New("trust: verification needs the registry keys to trust")
	}
	expectSeq := int64(0)
	for i, e := range entries {
		if e.RegistryID != registryID {
			return fmt.Errorf("entry %d: %w (%s)", e.LogSeq, ErrForeignEntry, e.RegistryID)
		}
		if i > 0 && e.LogSeq != expectSeq {
			return fmt.Errorf("entry %d follows entry %d: %w", e.LogSeq, expectSeq-1, ErrChainBroken)
		}
		expectSeq = e.LogSeq + 1

		canonical, err := canonjson.Canonicalize(e.Body)
		if err != nil {
			return fmt.Errorf("entry %d: %w: %v", e.LogSeq, ErrBodyAltered, err)
		}
		if digest := sha256.Sum256(canonical); !bytes.Equal(digest[:], e.BodyDigest) {
			return fmt.Errorf("entry %d: %w", e.LogSeq, ErrBodyAltered)
		}
		if !bytes.Equal(e.PrevHash, prev) {
			return fmt.Errorf("entry %d: %w", e.LogSeq, ErrChainBroken)
		}
		if !bytes.Equal(EntryHash(e.PrevHash, e.LogSeq, e.Type, e.BodyDigest), e.EntryHash) {
			return fmt.Errorf("entry %d: %w", e.LogSeq, ErrHashAltered)
		}
		if err := verifySigned(keys, e.SignerKeyID, e.LogSeq, signing.CtxRegistryEntry, headerEntry, e.SignedBytes, e.Signature,
			payloadOfEntry(e)); err != nil {
			return fmt.Errorf("entry %d: %w", e.LogSeq, err)
		}
		prev = e.EntryHash
	}
	return nil
}

// VerifyCheckpoint checks a checkpoint's signature and that entries 1..tree_size
// — supplied from genesis — hash to its head.
func VerifyCheckpoint(cp Checkpoint, entries []Entry, keys RegistryKeys) error {
	if err := verifySigned(keys, cp.SignerKeyID, cp.TreeSize, signing.CtxRegistryCheckpoint, headerCheckpoint, cp.SignedBytes,
		cp.Signature, payloadOfCheckpoint(cp)); err != nil {
		return fmt.Errorf("checkpoint %d: %w", cp.Seq, err)
	}
	if int64(len(entries)) < cp.TreeSize || (len(entries) > 0 && entries[0].LogSeq != 1) {
		return fmt.Errorf("checkpoint %d: the entries supplied do not reach entry %d from genesis", cp.Seq, cp.TreeSize)
	}
	covered := entries[:cp.TreeSize]
	if err := VerifyEntries(cp.RegistryID, Genesis(), covered, keys); err != nil {
		return fmt.Errorf("checkpoint %d: %w", cp.Seq, err)
	}
	if !bytes.Equal(covered[len(covered)-1].EntryHash, cp.HeadHash) {
		return fmt.Errorf("checkpoint %d: entry %d's hash is not the signed head: %w", cp.Seq, cp.TreeSize, ErrHashAltered)
	}
	return nil
}

// verifySigned checks a registry_ops signature, and that what it covers is
// exactly the payload the stored columns describe.
func verifySigned(keys RegistryKeys, keyID string, atSeq int64, ctx signing.Context, typ string, signed, sig []byte, want any) error {
	public, ok := keys.RegistryOpsKey(keyID, atSeq)
	if !ok {
		return fmt.Errorf("%w (%s)", ErrUntrustedSigner, keyID)
	}
	obj, err := signing.Verify(signing.Key{KeyID: keyID, Purpose: signing.PurposeRegistryOps, Algorithm: signing.Ed25519, Public: public},
		ctx, signed, sig)
	if err != nil {
		return err
	}
	if obj.Hdr.Typ != typ {
		return fmt.Errorf("%w: signed object is a %q", ErrSignatureMismatch, obj.Hdr.Typ)
	}
	expected, err := canonjson.Marshal(want)
	if err != nil {
		return err
	}
	if !bytes.Equal(obj.Payload, expected) {
		return ErrSignatureMismatch
	}
	return nil
}
