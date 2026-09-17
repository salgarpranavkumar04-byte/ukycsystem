package envelope

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
)

func dek(t *testing.T) []byte {
	t.Helper()
	k, err := NewDEK()
	if err != nil {
		t.Fatalf("NewDEK: %v", err)
	}
	return k
}

func aad() DataAAD {
	return DataAAD{
		TenantID:      "tnt_01",
		InstitutionID: "inst_01",
		ObjectType:    "ovd_record",
		ObjectID:      "ovd_01",
		Field:         "document_number",
		SchemaVersion: 1,
		DEKID:         "dek_01",
	}
}

func TestSealAndOpenRoundTrip(t *testing.T) {
	key := dek(t)
	plaintext := []byte("a value that must not appear in the ciphertext")

	sealed, err := Seal(key, aad(), plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if sealed.Alg != Algorithm || sealed.V != Version || sealed.AADProfile != DataAADProfile {
		t.Fatalf("envelope header is %+v", sealed)
	}
	if sealed.DEKID != "dek_01" {
		t.Fatalf("envelope names key %q", sealed.DEKID)
	}
	if strings.Contains(sealed.CT, "value") {
		t.Fatal("the ciphertext contains the plaintext")
	}

	got, err := Open(key, aad(), sealed)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round trip gave %q", got)
	}
}

func TestEveryOperationUsesAFreshNonce(t *testing.T) {
	// A repeated nonce under one key breaks GCM completely: it leaks the XOR of
	// the plaintexts and, worse, the authentication key.
	key := dek(t)
	seen := map[string]bool{}

	for range 200 {
		sealed, err := Seal(key, aad(), []byte("same plaintext every time"))
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		if seen[sealed.Nonce] {
			t.Fatal("a nonce repeated")
		}
		seen[sealed.Nonce] = true
	}

	// And identical plaintexts must not produce identical ciphertexts.
	a, _ := Seal(key, aad(), []byte("x"))
	b, _ := Seal(key, aad(), []byte("x"))
	if a.CT == b.CT {
		t.Fatal("the same plaintext sealed twice gave the same ciphertext")
	}
}

func TestAMovedCiphertextDoesNotOpen(t *testing.T) {
	// The reason the AAD exists: encryption stops someone reading a value, not
	// moving it. A value lifted into another row must fail rather than decrypt
	// and be attributed to the wrong person.
	key := dek(t)
	sealed, err := Seal(key, aad(), []byte("Priya's document number"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	moves := map[string]func(DataAAD) DataAAD{
		"another row":         func(a DataAAD) DataAAD { a.ObjectID = "ovd_02"; return a },
		"another field":       func(a DataAAD) DataAAD { a.Field = "name"; return a },
		"another object type": func(a DataAAD) DataAAD { a.ObjectType = "identity_block"; return a },
		"another tenant":      func(a DataAAD) DataAAD { a.TenantID = "tnt_02"; return a },
		"another institution": func(a DataAAD) DataAAD { a.InstitutionID = "inst_02"; return a },
		"another schema":      func(a DataAAD) DataAAD { a.SchemaVersion = 2; return a },
	}

	for name, move := range moves {
		t.Run(name, func(t *testing.T) {
			if _, err := Open(key, move(aad()), sealed); !errors.Is(err, ErrOpen) {
				t.Fatalf("got %v, want ErrOpen", err)
			}
		})
	}
}

func TestADifferentDEKIDIsRefusedBeforeDecryption(t *testing.T) {
	key := dek(t)
	sealed, err := Seal(key, aad(), []byte("x"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	other := aad()
	other.DEKID = "dek_99"
	if _, err := Open(key, other, sealed); err == nil {
		t.Fatal("an envelope opened under a context naming a different key")
	}
}

func TestTamperingIsDetected(t *testing.T) {
	key := dek(t)
	sealed, err := Seal(key, aad(), []byte("a value long enough to flip a bit in"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	t.Run("ciphertext", func(t *testing.T) {
		raw, _ := base64.RawURLEncoding.DecodeString(sealed.CT)
		raw[0] ^= 0x01
		tampered := sealed
		tampered.CT = base64.RawURLEncoding.EncodeToString(raw)
		if _, err := Open(key, aad(), tampered); !errors.Is(err, ErrOpen) {
			t.Fatalf("got %v, want ErrOpen", err)
		}
	})

	t.Run("tag", func(t *testing.T) {
		raw, _ := base64.RawURLEncoding.DecodeString(sealed.CT)
		raw[len(raw)-1] ^= 0x01
		tampered := sealed
		tampered.CT = base64.RawURLEncoding.EncodeToString(raw)
		if _, err := Open(key, aad(), tampered); !errors.Is(err, ErrOpen) {
			t.Fatalf("got %v, want ErrOpen", err)
		}
	})

	t.Run("nonce", func(t *testing.T) {
		raw, _ := base64.RawURLEncoding.DecodeString(sealed.Nonce)
		raw[0] ^= 0x01
		tampered := sealed
		tampered.Nonce = base64.RawURLEncoding.EncodeToString(raw)
		if _, err := Open(key, aad(), tampered); !errors.Is(err, ErrOpen) {
			t.Fatalf("got %v, want ErrOpen", err)
		}
	})

	t.Run("truncated tag", func(t *testing.T) {
		raw, _ := base64.RawURLEncoding.DecodeString(sealed.CT)
		tampered := sealed
		tampered.CT = base64.RawURLEncoding.EncodeToString(raw[:len(raw)-1])
		if _, err := Open(key, aad(), tampered); err == nil {
			t.Fatal("a truncated tag opened")
		}
	})

	t.Run("wrong key", func(t *testing.T) {
		if _, err := Open(dek(t), aad(), sealed); !errors.Is(err, ErrOpen) {
			t.Fatalf("got %v, want ErrOpen", err)
		}
	})
}

func TestAnUnsupportedEnvelopeIsRefused(t *testing.T) {
	key := dek(t)
	sealed, err := Seal(key, aad(), []byte("x"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	for name, mutate := range map[string]func(Sealed) Sealed{
		"version":     func(s Sealed) Sealed { s.V = 99; return s },
		"algorithm":   func(s Sealed) Sealed { s.Alg = "A128GCM"; return s },
		"aad profile": func(s Sealed) Sealed { s.AADProfile = WrapAADProfile; return s },
		"bad nonce":   func(s Sealed) Sealed { s.Nonce = "!!!"; return s },
		"short nonce": func(s Sealed) Sealed { s.Nonce = base64.RawURLEncoding.EncodeToString([]byte("abc")); return s },
		"bad ct":      func(s Sealed) Sealed { s.CT = "!!!"; return s },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Open(key, aad(), mutate(sealed)); err == nil {
				t.Fatalf("Open accepted an envelope with a bad %s", name)
			}
		})
	}
}

func TestAnIncompleteAADIsRefusedAtSealTime(t *testing.T) {
	// An empty component is a binding that is not there, and would make two
	// rows' ciphertexts interchangeable.
	key := dek(t)
	for name, mutate := range map[string]func(DataAAD) DataAAD{
		"no tenant":      func(a DataAAD) DataAAD { a.TenantID = ""; return a },
		"no institution": func(a DataAAD) DataAAD { a.InstitutionID = ""; return a },
		"no object type": func(a DataAAD) DataAAD { a.ObjectType = ""; return a },
		"no object id":   func(a DataAAD) DataAAD { a.ObjectID = ""; return a },
		"no field":       func(a DataAAD) DataAAD { a.Field = ""; return a },
		"no dek id":      func(a DataAAD) DataAAD { a.DEKID = ""; return a },
		"no schema":      func(a DataAAD) DataAAD { a.SchemaVersion = 0; return a },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Seal(key, mutate(aad()), []byte("x")); err == nil {
				t.Fatalf("Seal accepted an AAD with %s", name)
			}
		})
	}
}

func TestSealRejectsAKeyOfTheWrongSize(t *testing.T) {
	for _, size := range []int{0, 16, 24, 31, 33} {
		if _, err := Seal(make([]byte, size), aad(), []byte("x")); err == nil {
			t.Errorf("Seal accepted a %d-byte key", size)
		}
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	key := dek(t)
	sealed, err := Seal(key, aad(), []byte("stored in a column"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	stored, err := sealed.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	back, err := Decode(stored)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	got, err := Open(key, aad(), back)
	if err != nil {
		t.Fatalf("Open after a storage round trip: %v", err)
	}
	if string(got) != "stored in a column" {
		t.Fatalf("round trip gave %q", got)
	}
}

// ---------------------------------------------------------------- key wrapping

func wrapAAD() WrapAAD {
	return WrapAAD{
		DEKID:              "dek_01",
		OwnerInstitutionID: "inst_01",
		Purpose:            "pii",
		KEKID:              "kek_01",
		KEKVersion:         1,
	}
}

func TestWrapAndUnwrapRoundTrip(t *testing.T) {
	kek := dek(t)
	key := dek(t)

	nonce, wrapped, err := WrapKey(kek, wrapAAD(), key)
	if err != nil {
		t.Fatalf("WrapKey: %v", err)
	}
	if bytes.Contains(wrapped, key) {
		t.Fatal("the wrapped key contains the data key")
	}

	got, err := UnwrapKey(kek, wrapAAD(), nonce, wrapped)
	if err != nil {
		t.Fatalf("UnwrapKey: %v", err)
	}
	if !bytes.Equal(got, key) {
		t.Fatal("the unwrapped key is not the one wrapped")
	}
}

func TestAWrappedKeyCannotBeMoved(t *testing.T) {
	kek := dek(t)
	key := dek(t)
	nonce, wrapped, err := WrapKey(kek, wrapAAD(), key)
	if err != nil {
		t.Fatalf("WrapKey: %v", err)
	}

	for name, mutate := range map[string]func(WrapAAD) WrapAAD{
		"another owner":       func(a WrapAAD) WrapAAD { a.OwnerInstitutionID = "inst_02"; return a },
		"another purpose":     func(a WrapAAD) WrapAAD { a.Purpose = "biometric"; return a },
		"another dek id":      func(a WrapAAD) WrapAAD { a.DEKID = "dek_02"; return a },
		"another kek":         func(a WrapAAD) WrapAAD { a.KEKID = "kek_02"; return a },
		"another kek version": func(a WrapAAD) WrapAAD { a.KEKVersion = 2; return a },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := UnwrapKey(kek, mutate(wrapAAD()), nonce, wrapped); !errors.Is(err, ErrOpen) {
				t.Fatalf("got %v, want ErrOpen", err)
			}
		})
	}

	if _, err := UnwrapKey(dek(t), wrapAAD(), nonce, wrapped); !errors.Is(err, ErrOpen) {
		t.Fatal("a wrapped key unwrapped under the wrong KEK")
	}
}

func TestTheKEKVersionIsBoundToTheWrapButNotToTheData(t *testing.T) {
	// This is what makes rotation cheap: rewrapping a key under a new KEK
	// version must leave every existing ciphertext valid.
	data, err := DataAAD{
		TenantID: "t", InstitutionID: "i", ObjectType: "o", ObjectID: "1",
		Field: "f", SchemaVersion: 1, DEKID: "dek_01",
	}.Bytes()
	if err != nil {
		t.Fatalf("DataAAD: %v", err)
	}
	if bytes.Contains(data, []byte("kek")) {
		t.Fatalf("the data AAD mentions the KEK: %s", data)
	}

	wrap, err := wrapAAD().Bytes()
	if err != nil {
		t.Fatalf("WrapAAD: %v", err)
	}
	if !bytes.Contains(wrap, []byte(`"kek_version":1`)) {
		t.Fatalf("the wrap AAD does not bind the KEK version: %s", wrap)
	}
}

func TestWrapRejectsADataKeyOfTheWrongSize(t *testing.T) {
	kek := dek(t)
	for _, size := range []int{0, 16, 31, 33} {
		if _, _, err := WrapKey(kek, wrapAAD(), make([]byte, size)); err == nil {
			t.Errorf("WrapKey accepted a %d-byte data key", size)
		}
	}
}

func TestAnIncompleteWrapAADIsRefused(t *testing.T) {
	kek := dek(t)
	key := dek(t)
	for name, mutate := range map[string]func(WrapAAD) WrapAAD{
		"no dek id":      func(a WrapAAD) WrapAAD { a.DEKID = ""; return a },
		"no owner":       func(a WrapAAD) WrapAAD { a.OwnerInstitutionID = ""; return a },
		"no purpose":     func(a WrapAAD) WrapAAD { a.Purpose = ""; return a },
		"no kek id":      func(a WrapAAD) WrapAAD { a.KEKID = ""; return a },
		"no kek version": func(a WrapAAD) WrapAAD { a.KEKVersion = 0; return a },
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := WrapKey(kek, mutate(wrapAAD()), key); err == nil {
				t.Fatalf("WrapKey accepted a wrap AAD with %s", name)
			}
		})
	}
}

// ---------------------------------------------------------------- streams

func sealStream(t *testing.T, key []byte, plaintext []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := SealStream(key, aad(), bytes.NewReader(plaintext), &out); err != nil {
		t.Fatalf("SealStream: %v", err)
	}
	return out.Bytes()
}

func TestStreamRoundTripAtSeveralSizes(t *testing.T) {
	key := dek(t)

	sizes := map[string]int{
		"empty":              0,
		"one byte":           1,
		"under one chunk":    ChunkSize - 1,
		"exactly one chunk":  ChunkSize,
		"one chunk plus one": ChunkSize + 1,
		"several chunks":     ChunkSize*3 + 7,
	}

	for name, size := range sizes {
		t.Run(name, func(t *testing.T) {
			plaintext := make([]byte, size)
			if _, err := rand.Read(plaintext); err != nil {
				t.Fatalf("read entropy: %v", err)
			}

			ciphertext := sealStream(t, key, plaintext)
			// Only meaningful for a plaintext long enough not to turn up by
			// chance. A single random byte appears somewhere in ~41 bytes of
			// ciphertext about 15% of the time, which made this assertion fail
			// intermittently for the one-byte case without anything being wrong.
			if size >= 16 && bytes.Contains(ciphertext, plaintext) {
				t.Fatal("the stream contains its plaintext")
			}

			var out bytes.Buffer
			if err := OpenStream(key, aad(), bytes.NewReader(ciphertext), &out); err != nil {
				t.Fatalf("OpenStream: %v", err)
			}
			if !bytes.Equal(out.Bytes(), plaintext) {
				t.Fatalf("round trip gave %d bytes, want %d", out.Len(), size)
			}
		})
	}
}

func TestATruncatedStreamFails(t *testing.T) {
	// A file cut short must not open as a shorter file: that is how a document
	// loses the page that contradicts it.
	key := dek(t)
	plaintext := make([]byte, ChunkSize*3)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatalf("read entropy: %v", err)
	}
	ciphertext := sealStream(t, key, plaintext)

	for name, cut := range map[string]int{
		"mid-stream": len(ciphertext) / 2,
		"last chunk": len(ciphertext) - 10,
		"one byte":   len(ciphertext) - 1,
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			err := OpenStream(key, aad(), bytes.NewReader(ciphertext[:cut]), &out)
			if err == nil {
				t.Fatal("a truncated stream opened")
			}
			if out.Len() >= len(plaintext) {
				t.Fatal("a truncated stream produced the whole plaintext")
			}
		})
	}
}

func TestAnExtendedStreamFails(t *testing.T) {
	key := dek(t)
	ciphertext := sealStream(t, key, []byte("short"))

	extended := append(append([]byte(nil), ciphertext...), ciphertext[len(streamMagic)+streamNoncePrefix:]...)

	var out bytes.Buffer
	if err := OpenStream(key, aad(), bytes.NewReader(extended), &out); !errors.Is(err, ErrTrailing) {
		t.Fatalf("got %v, want ErrTrailing", err)
	}
}

func TestReorderedChunksFail(t *testing.T) {
	key := dek(t)
	plaintext := make([]byte, ChunkSize*2+100)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatalf("read entropy: %v", err)
	}
	ciphertext := sealStream(t, key, plaintext)

	header := ciphertext[:len(streamMagic)+streamNoncePrefix]
	body := ciphertext[len(streamMagic)+streamNoncePrefix:]

	frames := splitFrames(t, body)
	if len(frames) != 3 {
		t.Fatalf("%d chunks, want 3", len(frames))
	}

	swapped := append([]byte(nil), header...)
	swapped = append(swapped, frames[1]...)
	swapped = append(swapped, frames[0]...)
	swapped = append(swapped, frames[2]...)

	var out bytes.Buffer
	if err := OpenStream(key, aad(), bytes.NewReader(swapped), &out); err == nil {
		t.Fatal("a stream with reordered chunks opened")
	}
}

func TestADroppedMiddleChunkFails(t *testing.T) {
	key := dek(t)
	plaintext := make([]byte, ChunkSize*2+100)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatalf("read entropy: %v", err)
	}
	ciphertext := sealStream(t, key, plaintext)

	header := ciphertext[:len(streamMagic)+streamNoncePrefix]
	frames := splitFrames(t, ciphertext[len(streamMagic)+streamNoncePrefix:])

	spliced := append([]byte(nil), header...)
	spliced = append(spliced, frames[0]...)
	spliced = append(spliced, frames[2]...)

	var out bytes.Buffer
	if err := OpenStream(key, aad(), bytes.NewReader(spliced), &out); err == nil {
		t.Fatal("a stream with a chunk dropped opened")
	}
}

func TestAStreamCannotBeMovedToAnotherObject(t *testing.T) {
	key := dek(t)
	ciphertext := sealStream(t, key, []byte("a scanned document"))

	moved := aad()
	moved.ObjectID = "ovd_02"

	var out bytes.Buffer
	if err := OpenStream(key, moved, bytes.NewReader(ciphertext), &out); err == nil {
		t.Fatal("a stream opened under another object's context")
	}
}

func TestAStreamWithoutItsHeaderIsRefused(t *testing.T) {
	key := dek(t)
	ciphertext := sealStream(t, key, []byte("x"))

	var out bytes.Buffer
	if err := OpenStream(key, aad(), bytes.NewReader(ciphertext[4:]), &out); err == nil {
		t.Fatal("a stream with no magic opened")
	}
	if err := OpenStream(key, aad(), bytes.NewReader(nil), &out); err == nil {
		t.Fatal("an empty stream opened")
	}
}

func TestAHostileChunkLengthIsRefusedWithoutAllocating(t *testing.T) {
	// The length field is attacker-controlled. Trusting it would let a few
	// bytes ask for gigabytes.
	key := dek(t)
	header := []byte(streamMagic)
	header = append(header, make([]byte, streamNoncePrefix)...)
	header = append(header, 0xFF, 0xFF, 0xFF, 0xFF)

	var out bytes.Buffer
	if err := OpenStream(key, aad(), bytes.NewReader(header), &out); err == nil {
		t.Fatal("a stream claiming a 4 GiB chunk was accepted")
	}
}

func TestStreamsUseAFreshNoncePrefixPerObject(t *testing.T) {
	key := dek(t)
	seen := map[string]bool{}
	for range 50 {
		ciphertext := sealStream(t, key, []byte("same content"))
		prefix := string(ciphertext[len(streamMagic) : len(streamMagic)+streamNoncePrefix])
		if seen[prefix] {
			t.Fatal("a stream nonce prefix repeated")
		}
		seen[prefix] = true
	}
}

func TestSealStreamPropagatesAReadFailure(t *testing.T) {
	key := dek(t)
	var out bytes.Buffer
	err := SealStream(key, aad(), failingReader{}, &out)
	if err == nil {
		t.Fatal("SealStream ignored a read failure")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("disk on fire") }

// splitFrames breaks a stream body into its length-prefixed frames.
func splitFrames(t *testing.T, body []byte) [][]byte {
	t.Helper()

	var frames [][]byte
	r := bytes.NewReader(body)
	for {
		var length [4]byte
		if _, err := io.ReadFull(r, length[:]); errors.Is(err, io.EOF) {
			return frames
		} else if err != nil {
			t.Fatalf("read frame length: %v", err)
		}
		n := int(uint32(length[0])<<24 | uint32(length[1])<<16 | uint32(length[2])<<8 | uint32(length[3]))
		frame := make([]byte, 4+n)
		copy(frame, length[:])
		if _, err := io.ReadFull(r, frame[4:]); err != nil {
			t.Fatalf("read frame: %v", err)
		}
		frames = append(frames, frame)
	}
}
