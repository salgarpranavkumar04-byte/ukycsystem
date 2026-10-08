package portable

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

// EncodeBits compresses a status bitstring for a list payload.
func EncodeBits(bits []byte) (string, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(bits); err != nil {
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf.Bytes()), nil
}

// DecodeBits reads a list payload's bitstring. It reads exactly the bytes a
// list of that size holds and no more, so a compressed payload cannot expand
// into more than it claims.
func DecodeBits(p StatusListPayload) ([]byte, error) {
	if p.BitsPerEntry != BitsPerEntry || p.Encoding != StatusListEncoding || p.Size < MinStatusListSize || p.Size%4 != 0 {
		return nil, fmt.Errorf("portable: status list %s is not a %d-bit %s list of at least %d entries",
			p.ListID, BitsPerEntry, StatusListEncoding, MinStatusListSize)
	}
	raw, err := base64.RawURLEncoding.DecodeString(p.Bits)
	if err != nil {
		return nil, fmt.Errorf("portable: status list bits: %w", err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("portable: status list bits: %w", err)
	}
	want := p.Size * BitsPerEntry / 8
	out := make([]byte, want)
	if _, err := io.ReadFull(zr, out); err != nil {
		return nil, fmt.Errorf("portable: status list bits: %w", err)
	}
	if n, _ := zr.Read(make([]byte, 1)); n != 0 {
		return nil, errors.New("portable: status list bits run past the list's size")
	}
	return out, nil
}

// Entry reads one index's status from a bitstring.
func Entry(bits []byte, index int) (int, error) {
	if index < 0 || index/4 >= len(bits) {
		return 0, fmt.Errorf("portable: index %d is outside the list", index)
	}
	shift := uint(6 - 2*(index%4))
	return int(bits[index/4]>>shift) & 0b11, nil
}

// SetEntry writes one index's status into a bitstring.
func SetEntry(bits []byte, index, status int) error {
	if index < 0 || index/4 >= len(bits) {
		return fmt.Errorf("portable: index %d is outside the list", index)
	}
	if status < 0 || status > 3 {
		return fmt.Errorf("portable: status %d is not two bits", status)
	}
	shift := uint(6 - 2*(index%4))
	bits[index/4] = bits[index/4]&^(0b11<<shift) | byte(status)<<shift
	return nil
}
