#!/usr/bin/env bash
# Local mirror of CI. Exits non-zero on the first failure, so it can gate a
# commit: `scripts/verify.sh && git commit ...`.
#
# It exists because a hand-written verification line once joined the test run
# and the commit with ';', and a commit went in with a failing test. A script
# that stops on the first error cannot make that mistake.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
svc="$root/services/api-gateway"

if [ -f "$root/.env" ]; then
  set -a
  # shellcheck disable=SC1091
  . "$root/.env"
  set +a
fi
export PATH="$HOME/go/bin:$PATH"

step() { printf '\n==> %s\n' "$1"; }

# Finder and iCloud leave copies named "file 2.md" beside a file being edited,
# and "git add -A" after this script would commit them. Three did get
# committed once, stale copies of files that had since changed.
# The depguard negative test plants a deliberate violation and removes it in
# t.Cleanup — which a *killed* process never runs. A leftover fixture then
# fails the lint step with a confusing message about a rule the code does not
# actually break. Same lesson as a mutation sweep that dies before its
# restore: clean up what an interrupted run could not.
step "no leftover lint fixtures"
strays_lint="$(find "$root/services" -name 'zz_depguard_violation_test_fixture.go' -o -name 'zz_*_test_fixture.go' 2>/dev/null || true)"
if [ -n "$strays_lint" ]; then
  echo "removing fixtures left by an interrupted run:"; echo "$strays_lint"
  echo "$strays_lint" | while IFS= read -r f; do [ -n "$f" ] && rm -f "$f"; done
fi

step "no stray file copies"
strays="$(git -C "$root" ls-files --cached --others --exclude-standard | grep -E ' [0-9]+(\.[A-Za-z0-9]+)?$' || true)"
if [ -n "$strays" ]; then
  echo "stray copies (delete them, or rename if they are meant to exist):"; echo "$strays"; exit 1
fi

cd "$svc"

step "gofmt"
unformatted="$(gofmt -l .)"
if [ -n "$unformatted" ]; then
  echo "not gofmt-clean:"; echo "$unformatted"; exit 1
fi

step "go vet"
go vet ./...

step "golangci-lint"
golangci-lint run

# Stand-in providers compile only under the dev build tag. Without these two
# passes their code would never be vetted, linted or tested.
step "go vet (dev build tag)"
go vet -tags dev ./...

step "golangci-lint (dev build tag)"
golangci-lint run --build-tags dev

step "migrations are current"
go run ./cmd/migrate up

# Key custody is only evidence if it was exercised against the real thing, so
# OpenBao is started here the way PostgreSQL is expected to be running: the
# transit tests are the only proof that a data key is wrapped without the key
# ever being read. Where `bao` is not installed they skip, and the skip is
# allowed with that reason rather than silently passing.
if command -v bao >/dev/null; then
  step "OpenBao (transit, for the key-custody tests)"
  eval "$("$root/scripts/bao-dev.sh")"
fi

# Both runs fail on a skipped test as well as a failed one: a test that skipped
# for want of a database or a tool proves nothing (scripts/test-report.py).
step "tests (race detector)"
"$root/scripts/go-test.sh" -race -count=1 ./...

step "tests under the dev build tag (stand-in providers, end to end)"
"$root/scripts/go-test.sh" -race -count=1 -tags dev ./internal/providers/... ./internal/e2e/... ./internal/devwiring/...

step "PII lint"
cd "$root"
python3 scripts/lint-pii.py

step "secret scan"
python3 scripts/scan-secrets.py --self-test
python3 scripts/scan-secrets.py

printf '\nverify: all checks passed\n'
