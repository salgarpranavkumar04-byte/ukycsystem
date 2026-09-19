package portable

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"testing"
)

// Two bits per entry, most significant first, round-tripping through the
// compressed encoding; neighbours are untouched.
func TestStatusBitsRoundTrip(t *testing.T) {
	bits := make([]byte, MinStatusListSize/4)
	for index, status := range map[int]int{0: StatusRevoked, 1: StatusSuspended, 2: StatusSuperseded, 131071: StatusRevoked, 4097: StatusSuspended} {
		if err := SetEntry(bits, index, status); err != nil {
			t.Fatal(err)
		}
	}
	encoded, err := EncodeBits(bits)
	if err != nil {
		t.Fatal(err)
	}
	p := StatusListPayload{ListID: "sl", ListVersion: 1, BitsPerEntry: 2, Size: MinStatusListSize, Encoding: StatusListEncoding, Bits: encoded}
	decoded, err := DecodeBits(p)
	if err != nil || !bytes.Equal(decoded, bits) {
		t.Fatalf("the bitstring did not round-trip: %v", err)
	}
	for index, want := range map[int]int{0: StatusRevoked, 1: StatusSuspended, 2: StatusSuperseded, 3: StatusActive, 131071: StatusRevoked, 4096: StatusActive, 4097: StatusSuspended} {
		if got, err := Entry(decoded, index); err != nil || got != want {
			t.Errorf("index %d: %d, %v; want %d", index, got, err, want)
		}
	}
	if _, err := Entry(decoded, MinStatusListSize); err == nil {
		t.Error("an index past the list was read")
	}
}

// A list that is too small, or whose compressed bits expand past its size,
// is refused.
func TestStatusListsAreReadStrictly(t *testing.T) {
	small := StatusListPayload{ListID: "sl", BitsPerEntry: 2, Size: 1024, Encoding: StatusListEncoding}
	if _, err := DecodeBits(small); err == nil {
		t.Error("a list below the herd size was read")
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(make([]byte, MinStatusListSize/4+1))
	_ = zw.Close()
	long := StatusListPayload{ListID: "sl", BitsPerEntry: 2, Size: MinStatusListSize, Encoding: StatusListEncoding,
		Bits: base64.RawURLEncoding.EncodeToString(buf.Bytes())}
	if _, err := DecodeBits(long); err == nil {
		t.Error("bits longer than the list were read")
	}
}
