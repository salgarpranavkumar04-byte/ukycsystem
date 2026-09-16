package auth

import (
	"crypto/rand"
	"strings"
	"testing"
)

func TestGeneratedKeyVerifiesAndItsPartsAreDistinct(t *testing.T) {
	key, err := GenerateKey("dev")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	parsed, err := ParseKey(key.Plaintext)
	if err != nil {
		t.Fatalf("ParseKey: %v", err)
	}
	if parsed.Environment != "dev" {
		t.Fatalf("environment is %q, want dev", parsed.Environment)
	}
	if parsed.Prefix != key.Prefix {
		t.Fatalf("parsed prefix %q does not match the minted prefix %q", parsed.Prefix, key.Prefix)
	}

	if err := VerifySecret(key.Hash, parsed.secret); err != nil {
		t.Fatalf("a freshly minted key does not verify: %v", err)
	}

	// The prefix is a public handle; it must not be enough to authenticate.
	if err := VerifySecret(key.Hash, parsed.Prefix); err == nil {
		t.Fatal("the lookup prefix verified as the secret")
	}
}

func TestTheStoredHashDoesNotContainTheSecret(t *testing.T) {
	// If it did, a database read would be a key compromise, which is the whole
	// reason for hashing.
	key, err := GenerateKey("dev")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	secret := strings.Split(key.Plaintext, "_")[3]

	if strings.Contains(key.Hash, secret) {
		t.Fatal("the stored hash contains the secret verbatim")
	}
	if strings.Contains(key.Hash, key.Plaintext) {
		t.Fatal("the stored hash contains the whole key")
	}
}

func TestTwoKeysWithTheSameSecretHashDifferently(t *testing.T) {
	// Per-key salt. Without it, two principals sharing a secret would be
	// visible as identical hashes, and one table could be attacked once.
	a, err := HashSecret("the-same-secret")
	if err != nil {
		t.Fatalf("HashSecret: %v", err)
	}
	b, err := HashSecret("the-same-secret")
	if err != nil {
		t.Fatalf("HashSecret: %v", err)
	}
	if a == b {
		t.Fatal("the same secret produced the same hash twice; the salt is not per-key")
	}
	if err := VerifySecret(a, "the-same-secret"); err != nil {
		t.Fatalf("a salted hash does not verify: %v", err)
	}
	if err := VerifySecret(b, "the-same-secret"); err != nil {
		t.Fatalf("a salted hash does not verify: %v", err)
	}
}

func TestAWrongSecretIsRejected(t *testing.T) {
	hash, err := HashSecret("right")
	if err != nil {
		t.Fatalf("HashSecret: %v", err)
	}
	for _, wrong := range []string{"", "righ", "rights", "RIGHT", "wrong"} {
		if err := VerifySecret(hash, wrong); err == nil {
			t.Errorf("secret %q verified against a hash of \"right\"", wrong)
		}
	}
}

func TestMalformedKeysAreRejectedBeforeAnyLookup(t *testing.T) {
	cases := map[string]string{
		"empty":            "",
		"no separators":    "ukyclivesecretstuff",
		"wrong vendor":     "other_dev_prefix_secret",
		"too few parts":    "ukyc_dev_prefix",
		"too many parts":   "ukyc_dev_prefix_secret_extra",
		"empty prefix":     "ukyc_dev__secret",
		"empty secret":     "ukyc_dev_prefix_",
		"empty env":        "ukyc__prefix_secret",
		"just separators":  "___",
		"whitespace parts": "ukyc dev prefix secret",
	}
	for name, presented := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseKey(presented); err == nil {
				t.Fatalf("ParseKey accepted %q", presented)
			}
		})
	}
}

func TestATamperedHashIsRejectedRatherThanTreatedAsAMatch(t *testing.T) {
	hash, err := HashSecret("secret")
	if err != nil {
		t.Fatalf("HashSecret: %v", err)
	}

	cases := map[string]string{
		"not a hash":        "plaintext",
		"wrong algorithm":   strings.Replace(hash, "argon2id", "argon2i", 1),
		"no parameters":     "$argon2id$v=19$$salt$digest",
		"empty digest":      "$argon2id$v=19$m=65536,t=2,p=4$c2FsdA$",
		"malformed salt":    "$argon2id$v=19$m=65536,t=2,p=4$!!!$c2FsdA",
		"unknown version":   strings.Replace(hash, "v=19", "v=99", 1),
		"truncated":         hash[:len(hash)/2],
		"no dollar sign":    strings.ReplaceAll(hash, "$", "-"),
		"empty stored hash": "",
	}
	for name, stored := range cases {
		t.Run(name, func(t *testing.T) {
			if err := VerifySecret(stored, "secret"); err == nil {
				t.Fatalf("a %s stored hash verified", name)
			}
		})
	}
}

func TestKeysAreUnique(t *testing.T) {
	seenPrefix := map[string]bool{}
	seenKey := map[string]bool{}
	for range 10 {
		key, err := GenerateKey("dev")
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		if seenPrefix[key.Prefix] {
			t.Fatalf("prefix %s was minted twice", key.Prefix)
		}
		if seenKey[key.Plaintext] {
			t.Fatal("the same key was minted twice")
		}
		seenPrefix[key.Prefix] = true
		seenKey[key.Plaintext] = true
	}
}

func TestGenerateKeyRequiresAnEnvironment(t *testing.T) {
	// An environment-less key could be presented to any deployment.
	if _, err := GenerateKey(""); err == nil {
		t.Fatal("GenerateKey accepted an empty environment")
	}
	// The underscore is the field separator; an environment carrying one would
	// mint a key that reads as malformed.
	if _, err := GenerateKey("pre_prod"); err == nil {
		t.Fatal("GenerateKey accepted an environment containing the separator")
	}
}

func TestNoEncodedKeyPartContainsTheSeparator(t *testing.T) {
	// The bug this guards: base64's URL alphabet includes "_", so roughly one
	// key in twenty split into the wrong number of parts — an intermittent
	// failure that looks like a corrupt key.
	//
	// Driven through the encoder rather than GenerateKey, because the property
	// is about the alphabet and minting each sample would mean an Argon2id hash
	// for no added coverage.
	raw := make([]byte, secretBytes)
	for range 2000 {
		if _, err := rand.Read(raw); err != nil {
			t.Fatalf("read entropy: %v", err)
		}
		if encoded := encodeKeyPart(raw); strings.Contains(encoded, "_") {
			t.Fatalf("encoded key part contains the separator: %q", encoded)
		}
	}
}

func TestAMintedKeyHasExactlyThreeSeparators(t *testing.T) {
	for range 5 {
		key, err := GenerateKey("dev")
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		if got := strings.Count(key.Plaintext, "_"); got != 3 {
			t.Fatalf("key %q has %d separators, want 3", key.Plaintext, got)
		}
		if _, err := ParseKey(key.Plaintext); err != nil {
			t.Fatalf("a minted key does not parse: %v", err)
		}
	}
}

func TestRolesAreAClosedSet(t *testing.T) {
	for _, r := range Roles() {
		if !r.Valid() {
			t.Errorf("declared role %s does not validate", r)
		}
	}
	for _, r := range []Role{"", "admin", "root", "Onboarding", "issuer-admin"} {
		if r.Valid() {
			t.Errorf("role %q validated but is not in the closed set", r)
		}
	}
}

func TestPrincipalAuditIDIsPseudonymousNotTheLabel(t *testing.T) {
	// The label is operator-chosen free text and could name a person. It must
	// never be what lands in an event or an audit record.
	p := Principal{Label: "Priya's onboarding key"}
	if strings.Contains(p.AuditID(), "Priya") {
		t.Fatalf("the audit identifier carries the label: %s", p.AuditID())
	}
	if !strings.HasPrefix(p.AuditID(), "prin_") {
		t.Fatalf("audit identifier %q is not a prefixed principal id", p.AuditID())
	}
}

func TestHasRole(t *testing.T) {
	p := Principal{Roles: []Role{RoleOnboarding, RoleReviewer}}
	if !p.HasRole(RoleReviewer) {
		t.Error("a held role was not reported")
	}
	if p.HasRole(RoleGovernance) {
		t.Error("a role that is not held was reported as held")
	}
	if (Principal{}).HasRole(RoleOnboarding) {
		t.Error("a principal with no roles reported holding one")
	}
}
