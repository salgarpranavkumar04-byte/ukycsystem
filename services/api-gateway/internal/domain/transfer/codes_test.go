package transfer

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"testing"
)

// fakeDigests is a keyring with one fixed key.
type fakeDigests struct{}

func (fakeDigests) HMAC(purpose string, data []byte) ([]byte, int, error) {
	m := hmac.New(sha256.New, []byte("codes-test-key"))
	m.Write([]byte(purpose))
	m.Write(data)
	return m.Sum(nil), 1, nil
}

// A human code is read the way Crockford's alphabet intends: case, hyphens and
// spaces do not matter, I and L are 1, O is 0. U is not in the alphabet. The QR
// form is 128 bits; anything else is not a code. A code of one kind never
// digests like the same text of another.
func TestCodesAreReadForgivingly(t *testing.T) {
	d := fakeDigests{}
	want, err := parseCode(d, kindRequest, "AB1D-EF0H1K")
	if err != nil || want.locator != "AB1D" {
		t.Fatalf("the canonical form: %+v, %v", want, err)
	}
	for _, typed := range []string{"ab1d-ef0h1k", "AB1DEF0H1K", " ab1d ef0h 1k ", "ABID-EFOH1K", "abLd-efoH1k", "AB1D-EF0HIK"} {
		got, err := parseCode(d, kindRequest, typed)
		if err != nil || got.locator != want.locator || !bytes.Equal(got.humanHash, want.humanHash) {
			t.Errorf("%q reads as %+v, %v", typed, got, err)
		}
	}
	for _, bad := range []string{"AB1D-EF0H1U", "AB1D-EF0H1", "AB1D-EF0H1KK", "", "not a code at all", "AAAAAAAAAAAAAAAAAAAAA"} {
		if _, err := parseCode(d, kindRequest, bad); !errors.Is(err, errMalformedCode) {
			t.Errorf("%q: %v, want not a code", bad, err)
		}
	}
	c, err := newCode(d, kindShare)
	if err != nil {
		t.Fatal(err)
	}
	qr, err := parseCode(d, kindShare, c.QR)
	if err != nil || !qr.matches(c.qrHash, c.humanHash) {
		t.Fatalf("an issued QR form does not match its code: %v", err)
	}
	human, err := parseCode(d, kindShare, c.Human)
	if err != nil || human.locator != c.locator || !human.matches(c.qrHash, c.humanHash) {
		t.Fatalf("an issued human form does not match its code: %v", err)
	}
	other, err := parseCode(d, kindRequest, c.Human)
	if err != nil || other.matches(c.qrHash, c.humanHash) {
		t.Fatal("a share code's text redeemed as a request code")
	}
}
