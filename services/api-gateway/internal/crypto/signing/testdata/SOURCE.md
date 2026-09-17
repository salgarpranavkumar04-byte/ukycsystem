# RFC 8032 Ed25519 test vectors

Extracted on 2026-09-16 from the authoritative RFC text:

    https://www.rfc-editor.org/rfc/rfc8032.txt  section 7.1

All five vectors the section publishes: `TEST 1`, `TEST 2`, `TEST 3`,
`TEST 1024` and `TEST SHA(abc)`. Hex was taken from the RFC's own blocks with
page furniture removed; the test asserts the field lengths (32-byte seed,
32-byte public key, 64-byte signature) so a mis-transcription fails loudly
rather than quietly weakening the check.

The vectors exercise Go's `crypto/ed25519`, which is already tested upstream.
Their value here is as a tripwire: if this package ever starts hashing, prefixing
or otherwise pre-processing the bytes it claims to sign, these stop matching.
