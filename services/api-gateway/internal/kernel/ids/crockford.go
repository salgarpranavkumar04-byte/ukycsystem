package ids

import "errors"

// Crockford base32 without the ambiguous letters I, L, O and U. Sixteen bytes
// encode to exactly 26 characters, the same text form ULIDs use, so a
// time-ordered UUIDv7 stays lexicographically sortable in its printed form.
const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

const encodedLen = 26

var errBadEncoding = errors.New("ids: malformed identifier encoding")

// decodeTable maps a byte to its base32 value, or 0xFF when the character is
// not part of the alphabet. Lowercase input is accepted, and the ambiguous
// characters are folded the way Crockford specifies: I and L read as 1, O as 0.
var decodeTable = buildDecodeTable()

func buildDecodeTable() [256]byte {
	var t [256]byte
	for i := range t {
		t[i] = 0xFF
	}
	for i := 0; i < len(alphabet); i++ {
		c := alphabet[i]
		t[c] = byte(i)
		if c >= 'A' && c <= 'Z' {
			t[c+('a'-'A')] = byte(i)
		}
	}
	for _, p := range []struct {
		from byte
		to   byte
	}{{'I', '1'}, {'i', '1'}, {'L', '1'}, {'l', '1'}, {'O', '0'}, {'o', '0'}} {
		t[p.from] = t[p.to]
	}
	return t
}

// encode renders 16 bytes as 26 base32 characters, most significant bit first.
func encode(b [16]byte) string {
	out := make([]byte, encodedLen)
	// 26 characters hold 130 bits; the value is left-padded by two zero bits.
	var carry uint16
	bitCount := 0
	pos := encodedLen - 1
	for i := len(b) - 1; i >= 0; i-- {
		carry |= uint16(b[i]) << bitCount
		bitCount += 8
		for bitCount >= 5 {
			out[pos] = alphabet[carry&0x1F]
			pos--
			carry >>= 5
			bitCount -= 5
		}
	}
	if bitCount > 0 {
		out[pos] = alphabet[carry&0x1F]
		pos--
	}
	for pos >= 0 {
		out[pos] = alphabet[0]
		pos--
	}
	return string(out)
}

// decode parses 26 base32 characters back into 16 bytes.
func decode(s string) ([16]byte, error) {
	var b [16]byte
	if len(s) != encodedLen {
		return b, errBadEncoding
	}
	var carry uint16
	bitCount := 0
	pos := len(b) - 1
	for i := len(s) - 1; i >= 0; i-- {
		v := decodeTable[s[i]]
		if v == 0xFF {
			return [16]byte{}, errBadEncoding
		}
		carry |= uint16(v) << bitCount
		bitCount += 5
		for bitCount >= 8 {
			if pos < 0 {
				// More significant bits than 128 means the text is out of range.
				if carry&0xFF != 0 {
					return [16]byte{}, errBadEncoding
				}
				carry >>= 8
				bitCount -= 8
				continue
			}
			b[pos] = byte(carry & 0xFF)
			pos--
			carry >>= 8
			bitCount -= 8
		}
	}
	if pos >= 0 || carry != 0 {
		return [16]byte{}, errBadEncoding
	}
	return b, nil
}
