// Package envelope encrypts values and files under a per-object data key.
//
// AES-256-GCM with a fresh 96-bit nonce for every operation, and an associated
// data block that binds each ciphertext to the exact row, field and object it
// belongs to (docs/phase-1/07-encryption.md §22.4, §22.5).
//
// The binding is the part worth dwelling on. Encryption alone stops someone
// reading a value; it does nothing to stop them moving it. Without an AAD, a
// ciphertext lifted from one customer's row into another's would decrypt
// perfectly and attribute one person's document to someone else. The data AAD
// makes that a decryption failure.
//
// # What is not here
//
// Key custody. This package takes a 32-byte data key as an argument and never
// learns where it came from; wrapping, unwrapping and rotation belong to
// internal/crypto/keyprovider, which is the only package permitted to read key
// material from disk (ADR-010, enforced by depguard).
package envelope

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Algorithm as recorded in the stored envelope.
const Algorithm = "A256GCM"

// Format version of the stored envelope.
const Version = 1

// DEKSize is the data-key length: AES-256.
const DEKSize = 32

// NonceSize is 96 bits, the size GCM is specified for.
const NonceSize = 12

// TagSize is 128 bits. Truncated tags are not permitted (§22.5).
const TagSize = 16

// ChunkSize is the plaintext chunk size for streams (§22.5).
const ChunkSize = 64 * 1024

var (
	// ErrOpen means the ciphertext, nonce, tag or AAD did not match. It is
	// deliberately one error: which part failed is not something a caller can
	// act on, and distinguishing them tells an attacker what to vary.
	ErrOpen = errors.New("envelope: cannot open; the ciphertext, its context or its key is wrong")
	// ErrTruncated means a stream ended before its final chunk.
	ErrTruncated = errors.New("envelope: the stream ends before its final chunk")
	// ErrTrailing means data follows the final chunk of a stream.
	ErrTrailing = errors.New("envelope: data follows the final chunk")
)

// Sealed is the stored envelope (§22.4).
type Sealed struct {
	V          int    `json:"v"`
	Alg        string `json:"alg"`
	AADProfile string `json:"aad_profile"`
	DEKID      string `json:"dek_id"`
	Nonce      string `json:"nonce"`
	CT         string `json:"ct"`
}

// NewDEK returns a fresh data key.
//
// A failure to read the system entropy source is fatal to the operation: there
// is no fallback, because a predictable key is worse than no encryption in that
// it looks encrypted (§22.5).
func NewDEK() ([]byte, error) {
	dek := make([]byte, DEKSize)
	if _, err := rand.Read(dek); err != nil {
		return nil, fmt.Errorf("envelope: read entropy for a data key: %w", err)
	}
	return dek, nil
}

// Seal encrypts a value under dek, bound to aad.
func Seal(dek []byte, aad DataAAD, plaintext []byte) (Sealed, error) {
	gcm, err := newGCM(dek)
	if err != nil {
		return Sealed{}, err
	}
	aadBytes, err := aad.Bytes()
	if err != nil {
		return Sealed{}, err
	}

	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return Sealed{}, fmt.Errorf("envelope: read entropy for a nonce: %w", err)
	}

	ct := gcm.Seal(nil, nonce, plaintext, aadBytes)
	return Sealed{
		V:          Version,
		Alg:        Algorithm,
		AADProfile: DataAADProfile,
		DEKID:      aad.DEKID,
		Nonce:      encode(nonce),
		CT:         encode(ct),
	}, nil
}

// Open decrypts a value. It returns no partial plaintext on failure.
func Open(dek []byte, aad DataAAD, s Sealed) ([]byte, error) {
	if s.V != Version {
		return nil, fmt.Errorf("envelope: version %d is not supported", s.V)
	}
	if s.Alg != Algorithm {
		return nil, fmt.Errorf("envelope: algorithm %q is not supported", s.Alg)
	}
	if s.AADProfile != DataAADProfile {
		return nil, fmt.Errorf("envelope: AAD profile %q is not the data profile", s.AADProfile)
	}
	if s.DEKID != aad.DEKID {
		// The envelope names one key, the caller's binding another. Opening
		// anyway would decrypt under a binding nobody stored it with.
		return nil, fmt.Errorf("envelope: envelope names key %q, context names %q", s.DEKID, aad.DEKID)
	}

	gcm, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	aadBytes, err := aad.Bytes()
	if err != nil {
		return nil, err
	}

	nonce, err := decode(s.Nonce)
	if err != nil {
		return nil, fmt.Errorf("envelope: nonce is not base64url: %w", err)
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("envelope: nonce is %d bytes, want %d", len(nonce), NonceSize)
	}
	ct, err := decode(s.CT)
	if err != nil {
		return nil, fmt.Errorf("envelope: ciphertext is not base64url: %w", err)
	}
	if len(ct) < TagSize {
		return nil, fmt.Errorf("envelope: ciphertext is shorter than its tag")
	}

	plaintext, err := gcm.Open(nil, nonce, ct, aadBytes)
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}

// MarshalJSON / UnmarshalJSON helpers for storing the envelope in a column.

// Encode renders a sealed envelope for storage.
func (s Sealed) Encode() ([]byte, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("envelope: encode: %w", err)
	}
	return b, nil
}

// Decode reads a stored envelope.
func Decode(b []byte) (Sealed, error) {
	var s Sealed
	if err := json.Unmarshal(b, &s); err != nil {
		return Sealed{}, fmt.Errorf("envelope: decode: %w", err)
	}
	return s, nil
}

// WrapKey encrypts a data key under a key-encryption key.
//
// Separate from Seal because the two bind different things: data ciphertext is
// bound to its row and deliberately not to the KEK version, so a rotation does
// not invalidate it; a wrapped key is bound to its owner, purpose and KEK
// version, so it cannot be moved or unwrapped under the wrong one (§22.4).
func WrapKey(kek []byte, aad WrapAAD, dek []byte) (nonce, wrapped []byte, err error) {
	if len(dek) != DEKSize {
		return nil, nil, fmt.Errorf("envelope: data key is %d bytes, want %d", len(dek), DEKSize)
	}
	gcm, err := newGCM(kek)
	if err != nil {
		return nil, nil, err
	}
	aadBytes, err := aad.Bytes()
	if err != nil {
		return nil, nil, err
	}

	nonce = make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("envelope: read entropy for a wrap nonce: %w", err)
	}
	return nonce, gcm.Seal(nil, nonce, dek, aadBytes), nil
}

// UnwrapKey decrypts a data key.
func UnwrapKey(kek []byte, aad WrapAAD, nonce, wrapped []byte) ([]byte, error) {
	gcm, err := newGCM(kek)
	if err != nil {
		return nil, err
	}
	aadBytes, err := aad.Bytes()
	if err != nil {
		return nil, err
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("envelope: wrap nonce is %d bytes, want %d", len(nonce), NonceSize)
	}

	dek, err := gcm.Open(nil, nonce, wrapped, aadBytes)
	if err != nil {
		return nil, ErrOpen
	}
	if len(dek) != DEKSize {
		return nil, fmt.Errorf("envelope: unwrapped key is %d bytes, want %d", len(dek), DEKSize)
	}
	return dek, nil
}

// ---------------------------------------------------------------- streams

// Stream framing. A fixed header followed by length-prefixed chunks.
const (
	streamMagic       = "UKS1"
	streamNoncePrefix = 8 // 64 random bits per object; the low 32 are the counter
	maxChunkFrame     = ChunkSize + TagSize
)

// SealStream encrypts a reader to a writer in 64 KiB chunks (§22.5).
//
// Each chunk's nonce is the object's random prefix followed by the chunk
// counter, and each chunk's AAD carries its index and whether it is the last.
// Together those make reordering, dropping, duplicating, truncating and
// extending the stream all fail to open, none of which a plain per-chunk
// encryption would catch.
func SealStream(dek []byte, aad DataAAD, r io.Reader, w io.Writer) error {
	gcm, err := newGCM(dek)
	if err != nil {
		return err
	}
	aadBytes, err := aad.Bytes()
	if err != nil {
		return err
	}

	prefix := make([]byte, streamNoncePrefix)
	if _, err := rand.Read(prefix); err != nil {
		return fmt.Errorf("envelope: read entropy for a stream nonce: %w", err)
	}

	if _, err := w.Write([]byte(streamMagic)); err != nil {
		return fmt.Errorf("envelope: write stream header: %w", err)
	}
	if _, err := w.Write(prefix); err != nil {
		return fmt.Errorf("envelope: write stream header: %w", err)
	}

	buf := make([]byte, ChunkSize)
	var index uint32

	for {
		n, readErr := io.ReadFull(r, buf)
		final := false
		switch {
		case errors.Is(readErr, io.EOF):
			// An empty input still gets one final chunk, so that an empty file
			// and a truncated one are not the same thing.
			final = true
			n = 0
		case errors.Is(readErr, io.ErrUnexpectedEOF):
			final = true
		case readErr != nil:
			return fmt.Errorf("envelope: read plaintext: %w", readErr)
		default:
			// A full chunk. Whether it is the last is not yet known.
		}

		if !final {
			// Peek one byte to find out whether more follows, so the last full
			// chunk is marked final rather than followed by an empty one.
			var probe [1]byte
			pn, perr := io.ReadFull(r, probe[:])
			switch {
			case errors.Is(perr, io.EOF):
				final = true
			case perr != nil && !errors.Is(perr, io.ErrUnexpectedEOF):
				return fmt.Errorf("envelope: read plaintext: %w", perr)
			default:
				r = io.MultiReader(bytesReader(probe[:pn]), r)
			}
		}

		ct := gcm.Seal(nil, streamNonce(prefix, index), buf[:n], chunkAAD(aadBytes, index, final))
		if err := writeFrame(w, ct); err != nil {
			return err
		}

		if final {
			return nil
		}
		index++
		if index == 0 {
			return errors.New("envelope: stream is longer than the chunk counter allows")
		}
	}
}

// OpenStream decrypts a stream written by SealStream.
func OpenStream(dek []byte, aad DataAAD, r io.Reader, w io.Writer) error {
	gcm, err := newGCM(dek)
	if err != nil {
		return err
	}
	aadBytes, err := aad.Bytes()
	if err != nil {
		return err
	}

	header := make([]byte, len(streamMagic)+streamNoncePrefix)
	if _, err := io.ReadFull(r, header); err != nil {
		return fmt.Errorf("envelope: read stream header: %w", err)
	}
	if string(header[:len(streamMagic)]) != streamMagic {
		return errors.New("envelope: not a uKYC encrypted stream")
	}
	prefix := header[len(streamMagic):]

	var index uint32
	for {
		frame, err := readFrame(r)
		if errors.Is(err, io.EOF) {
			// The stream ran out without a chunk that said it was the last.
			return ErrTruncated
		}
		if err != nil {
			return err
		}

		nonce := streamNonce(prefix, index)

		// Try the chunk as non-final first, then as final. The AAD is what
		// decides, so a truncated stream cannot pass its last surviving chunk
		// off as the end.
		plaintext, openErr := gcm.Open(nil, nonce, frame, chunkAAD(aadBytes, index, false))
		if openErr == nil {
			if _, err := w.Write(plaintext); err != nil {
				return fmt.Errorf("envelope: write plaintext: %w", err)
			}
			index++
			if index == 0 {
				return errors.New("envelope: stream is longer than the chunk counter allows")
			}
			continue
		}

		plaintext, openErr = gcm.Open(nil, nonce, frame, chunkAAD(aadBytes, index, true))
		if openErr != nil {
			return ErrOpen
		}
		if _, err := w.Write(plaintext); err != nil {
			return fmt.Errorf("envelope: write plaintext: %w", err)
		}

		// Nothing may follow the final chunk.
		if _, err := readFrame(r); !errors.Is(err, io.EOF) {
			return ErrTrailing
		}
		return nil
	}
}

func streamNonce(prefix []byte, index uint32) []byte {
	nonce := make([]byte, NonceSize)
	copy(nonce, prefix)
	binary.BigEndian.PutUint32(nonce[streamNoncePrefix:], index)
	return nonce
}

func writeFrame(w io.Writer, frame []byte) error {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(frame)))
	if _, err := w.Write(length[:]); err != nil {
		return fmt.Errorf("envelope: write chunk length: %w", err)
	}
	if _, err := w.Write(frame); err != nil {
		return fmt.Errorf("envelope: write chunk: %w", err)
	}
	return nil
}

func readFrame(r io.Reader) ([]byte, error) {
	var length [4]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("envelope: read chunk length: %w", err)
	}

	n := binary.BigEndian.Uint32(length[:])
	if n < TagSize || n > maxChunkFrame {
		// A length field is attacker-controlled; refuse to allocate on its word.
		return nil, fmt.Errorf("envelope: chunk length %d is out of range", n)
	}

	frame := make([]byte, n)
	if _, err := io.ReadFull(r, frame); err != nil {
		return nil, ErrTruncated
	}
	return frame, nil
}

// ---------------------------------------------------------------- helpers

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != DEKSize {
		return nil, fmt.Errorf("envelope: key is %d bytes, want %d", len(key), DEKSize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("envelope: build cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("envelope: build GCM: %w", err)
	}
	if gcm.Overhead() != TagSize {
		return nil, fmt.Errorf("envelope: tag is %d bytes, want %d", gcm.Overhead(), TagSize)
	}
	return gcm, nil
}

func encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func decode(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// bytesReader avoids importing bytes just for one reader.
type byteSliceReader struct {
	b []byte
	i int
}

func bytesReader(b []byte) io.Reader { return &byteSliceReader{b: b} }

func (r *byteSliceReader) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
}
