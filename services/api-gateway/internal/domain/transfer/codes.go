package transfer

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"ukyc/services/api-gateway/internal/crypto/digest"
)

// Codes (04 §15.2). Each is two independent secrets that redeem the same code:
// 128 random bits shown as a QR payload, and a 10-character human form — a
// 4-character locator and a 6-character secret — from Crockford's base32
// alphabet, which has no I, L, O or U to misread. Only keyed digests are kept.
// A wrong secret under a real locator counts against that code.

// humanAlphabet is Crockford's base32.
const humanAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// Code kinds, mixed into every digest so one kind's code never redeems another.
const (
	kindRequest = "request-code"
	kindShare   = "share-code"
)

// Code is a code as shown once, at issue.
type Code struct {
	// QR is the 128-bit form, base64url.
	QR string
	// Human is the typed form, "LLLL-SSSSSS".
	Human string
}

// Digester is the keyring codes are digested with.
type Digester interface {
	HMAC(purpose string, data []byte) ([]byte, int, error)
}

type issuedCode struct {
	Code
	locator           string
	qrHash, humanHash []byte
}

func newCode(d Digester, kind string) (issuedCode, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return issuedCode{}, fmt.Errorf("transfer: draw a code: %w", err)
	}
	human, err := randomHuman(10)
	if err != nil {
		return issuedCode{}, err
	}
	c := issuedCode{Code: Code{QR: base64.RawURLEncoding.EncodeToString(raw), Human: human[:4] + "-" + human[4:]}, locator: human[:4]}
	if c.qrHash, err = codeDigest(d, kind, "qr", c.QR); err != nil {
		return issuedCode{}, err
	}
	if c.humanHash, err = codeDigest(d, kind, "human", human); err != nil {
		return issuedCode{}, err
	}
	return c, nil
}

func randomHuman(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("transfer: draw a code: %w", err)
	}
	out := make([]byte, n)
	for i, v := range b {
		out[i] = humanAlphabet[int(v)%len(humanAlphabet)] // 256 is a multiple of 32: no bias
	}
	return string(out), nil
}

func codeDigest(d Digester, kind, form, value string) ([]byte, error) {
	sum, _, err := d.HMAC(digest.PurposeIndex, []byte("ukyc/"+kind+"/"+form+"/v1|"+value))
	if err != nil {
		return nil, fmt.Errorf("transfer: digest a code: %w", err)
	}
	return sum, nil
}

// presented is a code as a holder typed or scanned it.
type presented struct {
	qrHash    []byte // set for the 128-bit form
	locator   string // set, with humanHash, for the human form
	humanHash []byte
}

var errMalformedCode = errors.New("transfer: not a code")

// parseCode reads either form. The human form is forgiving in the ways
// Crockford's alphabet intends: case, hyphens and spaces, and I, L and O read
// as 1, 1 and 0.
func parseCode(d Digester, kind, value string) (presented, error) {
	value = strings.TrimSpace(value)
	norm := strings.Map(func(r rune) rune {
		switch r {
		case '-', ' ':
			return -1
		case 'i', 'I', 'l', 'L':
			return '1'
		case 'o', 'O':
			return '0'
		}
		if r >= 'a' && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}, value)
	if len(norm) == 10 && strings.Trim(norm, humanAlphabet) == "" {
		h, err := codeDigest(d, kind, "human", norm)
		if err != nil {
			return presented{}, err
		}
		return presented{locator: norm[:4], humanHash: h}, nil
	}
	if raw, err := base64.RawURLEncoding.DecodeString(value); err == nil && len(raw) == 16 {
		h, err := codeDigest(d, kind, "qr", value)
		if err != nil {
			return presented{}, err
		}
		return presented{qrHash: h}, nil
	}
	return presented{}, errMalformedCode
}

// matches reports whether a stored code is the one presented: the QR form by
// its digest, the human form by constant-time comparison of the secret's.
func (p presented) matches(qrHash, humanHash []byte) bool {
	if p.qrHash != nil {
		return subtle.ConstantTimeCompare(p.qrHash, qrHash) == 1
	}
	return subtle.ConstantTimeCompare(p.humanHash, humanHash) == 1
}
