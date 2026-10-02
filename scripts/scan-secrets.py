#!/usr/bin/env python3
"""Fail the build if key material or a credential is committed to the repository.

Rationale
---------
"No secrets, keys, or credentials in code, config, or logs — ever" (CLAUDE.md),
and Gate 1A requires that no key material lives in the repository
(docs/phase-1/gate-1a-record.md item 5). Key-encryption keys, digest keys and
signing keys live in files under SECRETS_PATH, outside the tree; a scan is what
proves one never arrives inside it.

What it checks, over every file git tracks or would add
-------------------------------------------------------
1. Key material by shape: private key blocks (PEM, OpenSSH, PuTTY) and files
   whose extension says they hold a key.
2. Credentials by shape: uKYC API keys, provider tokens (AWS, GitHub, Google,
   Slack, Stripe), and connection strings carrying a password that is not the
   documented local development one.
3. Anything else that looks like key material: a long high-entropy run of
   base64 or hex, outside the contexts where such a run is a digest or a
   dependency hash rather than a key.

Deliberate limits
-----------------
It reads the working tree, not history: a secret committed and later removed is
still in the history, and removing it is a rotation-and-rewrite exercise, not
something a scan can undo. It is a shape scan, so it cannot recognise a secret
that looks like ordinary text.

    python3 scripts/scan-secrets.py              scan the repository
    python3 scripts/scan-secrets.py --self-test  check the detectors still fire

Exit code 0 when clean, 1 with a report otherwise.
"""
from __future__ import annotations

import math
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# The one credential that is allowed to appear in the tree: the local
# development database password, which is created by scripts/db-bootstrap.sql,
# documented in .env.example, and worthless anywhere else.
DEV_DB_PASSWORD = "ukyc_dev"

# Files reviewed and allowed to hold key-shaped values, each with the reason.
# An entry whose file no longer exists is itself a finding, so the list cannot
# quietly outlive what it excuses.
ALLOWED_FILES = {
    "services/api-gateway/internal/crypto/signing/testdata/rfc8032-ed25519.json":
        "RFC 8032 §7.1 test vectors: keys published in the standard, used to prove the "
        "Ed25519 implementation matches it. Public by design; nothing is signed with them.",
    "services/api-gateway/internal/crypto/signing/testdata/small-order-ed25519.json":
        "Ed25519 public keys of small order and non-canonical encodings, which the registry must "
        "refuse. Well-known curve points with no private key; the test proves each is refused.",
}

# Patterns that are key material or a credential wherever they appear.
PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("private key block", re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----"),
     "A private key. Keys belong under SECRETS_PATH, never in the tree."),
    ("PuTTY key", re.compile(r"PuTTY-User-Key-File"), "A private key file."),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "An AWS credential."),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "A GitHub token."),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "A Google API key."),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b"), "A Slack token."),
    ("Stripe secret key", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b"), "A Stripe secret key."),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\."),
     "A signed token, which may carry a credential."),
    # OpenBao and Vault service, batch and recovery tokens. New in Phase 2
    # (P2.1): the gateway now authenticates to OpenBao, and a token in the
    # tree would open every institution's key-encryption keys at once.
    ("OpenBao/Vault token", re.compile(r"\b(?:hv[sbr]\.|s\.)[A-Za-z0-9_\-]{24,}\b"),
     "An OpenBao or Vault token. It opens the transit mount: keep it in the environment, never in the tree."),
]

# A uKYC API key: ukyc_<env>_<prefix>_<secret>, base32. Only a secret with real
# entropy is a finding; a test's placeholder of repeated letters is not a key.
API_KEY = re.compile(r"\bukyc_(?:dev|test|prod)_[A-Z2-7]{10,}_([A-Z2-7]{40,})\b")
API_KEY_ENTROPY = 3.5

# A connection string with a password in it.
DSN = re.compile(r"[a-z][a-z0-9+.\-]*://[A-Za-z0-9_.\-]+:([^@\s\"'`/]{3,})@")

# File extensions that hold key material by definition.
KEY_SUFFIXES = {".key", ".pem", ".p12", ".pfx", ".jks", ".keystore", ".asc", ".ppk"}

# Paths where a long high-entropy run is a digest, a dependency hash or
# generated output rather than a key.
ENTROPY_SKIP = re.compile(
    r"(?:^|/)(?:go\.sum|go\.work\.sum|package-lock\.json|yarn\.lock|pnpm-lock\.yaml)$"
    r"|(?:^|/)generated/|\.golden$|\.svg$|\.png$|\.jpg$|\.pdf$"
)

# A run of base64 or hex long enough to be a key, in a context that is not a
# digest. Digests in this repository are written with their algorithm.
B64_RUN = re.compile(r"(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/_\-]{50,}={0,2}(?![A-Za-z0-9+/=_\-])")
HEX_RUN = re.compile(r"(?<![0-9a-fA-Fx])[0-9a-f]{64,}(?![0-9a-fA-F])")
DIGEST_CONTEXT = re.compile(
    r"sha256:|sha512:|sha1:|h1:|hmac|digest|hash|checksum|integrity|"
    r"head_hash|record_hash|prev_hash|payload_hmac|input_digest|weights_digest|"
    r"lookup_index|fingerprint|commitment|nonce|salt|ciphertext|public[_ ]key",
    re.I,
)
ENTROPY_FLOOR = 4.2
HEX_ENTROPY_FLOOR = 3.5


def looks_encoded(run: str) -> bool:
    """Whether a base64-alphabet run looks like encoded bytes rather than words.

    Random bytes in base64 use both cases and digits throughout — about one
    character in six is a digit. Identifiers, file names and anchors in this
    repository are words: long, mixed-case or kebab-case, and nearly digit-free.
    """
    digits = sum(c.isdigit() for c in run)
    return (
        any(c.isupper() for c in run)
        and any(c.islower() for c in run)
        and digits / len(run) >= 0.08
        and entropy(run) >= ENTROPY_FLOOR
    )


def entropy(s: str) -> float:
    """Shannon entropy per character."""
    if not s:
        return 0.0
    return -sum(
        (n / len(s)) * math.log2(n / len(s))
        for n in (s.count(c) for c in set(s))
    )


def tracked_files() -> list[Path]:
    # Tracked files and untracked ones git would add: the scan runs before a
    # commit as well as in CI, and a new file is exactly where a key arrives.
    out = subprocess.run(
        ["git", "-C", str(REPO), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        check=True, capture_output=True, text=True,
    ).stdout
    return [REPO / p for p in out.split("\0") if p]


def scan_text(rel: str, text: str) -> list[str]:
    problems: list[str] = []
    for n, line in enumerate(text.splitlines(), 1):
        if "scan-secrets" in line or "scan-secrets.py" in rel:
            # The scanner's own patterns are not findings.
            continue
        for label, pattern, why in PATTERNS:
            if pattern.search(line):
                problems.append(f"{rel}:{n}: {label}. {why}")
        for secret in API_KEY.findall(line):
            if entropy(secret) >= API_KEY_ENTROPY:
                problems.append(f"{rel}:{n}: a uKYC API key. Keys are shown once at creation and never stored.")
        for password in DSN.findall(line):
            if password != DEV_DB_PASSWORD and "CHANGE_ME" not in password:
                problems.append(
                    f"{rel}:{n}: a connection string carries a password. "
                    f"Connection strings come from the environment, not the tree."
                )
        if ENTROPY_SKIP.search(rel) or DIGEST_CONTEXT.search(line):
            continue
        runs = [r for r in B64_RUN.findall(line) if looks_encoded(r)]
        runs += [r for r in HEX_RUN.findall(line) if entropy(r) >= HEX_ENTROPY_FLOOR]
        for run in runs:
            problems.append(
                f"{rel}:{n}: a {len(run)}-character high-entropy value. "
                f"If it is key material it must not be committed; if it is a digest, "
                f"write it with its algorithm (sha256:…)."
            )
    return problems


def scan_repo() -> list[str]:
    problems: list[str] = []
    tracked = tracked_files()
    names = {str(p.relative_to(REPO)) for p in tracked}
    for allowed in ALLOWED_FILES:
        if allowed not in names:
            problems.append(f"{allowed}: allowlisted in scan-secrets.py but no longer tracked; remove the entry.")
    for path in tracked:
        rel = str(path.relative_to(REPO))
        if rel in ALLOWED_FILES:
            continue
        if path.suffix in KEY_SUFFIXES:
            problems.append(f"{rel}: a {path.suffix} file is in the tree. Key material never enters it.")
            continue
        if not path.exists():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # binary or unreadable: nothing to read a secret out of
        problems.extend(scan_text(rel, text))
    return problems


# Every detector is exercised, so that a pattern that stops matching is a
# failing build rather than a scan that quietly finds nothing.
SELF_TEST = [
    ("private key", "-----BEGIN OPENSSH PRIVATE KEY-----"),
    ("wrapped private key", "  key: -----BEGIN EC PRIVATE KEY-----"),
    ("uKYC API key", "ukyc_prod_MFZWIZLTOQ_" + "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBV"),
    ("AWS key", "AKIAIOSFODNN7EXAMPLE"),
    ("GitHub token", "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"),
    ("Google key", "AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"),
    ("Slack token", "xoxb-123456789012-abcdefghijkl"),
    ("Stripe key", "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"),
    ("JWT", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature"),
    ("password in a DSN", "postgres://ukyc_app:hunter2correcthorse@db.internal:5432/ukyc"),
    ("raw key material", "kek = " + "Zx9Kq2Lm7Rt4Vw8Yb3Nd6Pf1Hj5Sg0Ac2Ue7Ik4Oq9Wz6Xv3Bn8Tr5"),
    ("raw hex key", "seed: " + "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"),
    ("OpenBao service token", "BAO_TOKEN=hvs." + "CAESIJ1qK9mX3nQ7wR2tY8uV4bN6pL0aZ5cE"),
    ("OpenBao legacy token", "token: s." + "7h3Qk9Lm2Rt5Vw8Yb1Nd4Pf6Hj0Sg3Ac"),
]


def self_test() -> int:
    failures = []
    for name, line in SELF_TEST:
        if not scan_text("example.txt", line):
            failures.append(f"the scan no longer detects: {name}")
    # And a clean line stays clean, or the scan is noise nobody will act on.
    for clean in [
        "POSTGRES_DSN=postgres://ukyc_app:ukyc_dev@localhost:5432/ukyc?sslmode=disable",
        'const DigestPrefix = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"',
        "// head_hash 8sT2nX4mQ9vL1kR7wZ3yB6dF0gJ5hC8aE2iU4oP7sV1nM6xK9qW3tY5rA0bG2cH4",
        "SECRETS_PATH=/Users/CHANGE_ME/.ukyc/secrets",
        "func TestTheGatewayRunsOnboardingWithoutBeingDrivenByAnythingButItself(t *testing.T) {",
        "see [10 §30.20](10-state-machines.md#3020-audit-record-and-checkpoint-checkpoint)",
        'bogus := "ukyc_dev_AAAAAAAAAAAAAAAAAAAAAA_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"',
    ]:
        if scan_text("example.txt", clean):
            failures.append(f"the scan flags a line it should not: {clean[:60]}")
    if failures:
        print("secret scan self-test failed:\n")
        for f in failures:
            print("  " + f)
        return 1
    print(f"secret scan self-test: {len(SELF_TEST)} detectors fire, clean lines stay clean")
    return 0


def main() -> int:
    if "--self-test" in sys.argv:
        return self_test()
    problems = scan_repo()
    if problems:
        print("secret scan failed:\n")
        for p in problems:
            print("  " + p)
        print(f"\n{len(problems)} problem(s). Nothing secret belongs in the tree; "
              f"see CLAUDE.md and docs/phase-1/07-encryption.md §22.6.")
        return 1
    print("secret scan: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
