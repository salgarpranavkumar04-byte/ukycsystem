#!/usr/bin/env bash
# Runs go test with the given arguments, and fails on a failed test, a build
# error, or a test that skipped when it should have run (scripts/test-report.py).
# Used by verify.sh and CI, so neither can go green on skipped evidence.
#
#   scripts/go-test.sh -race -count=1 ./...
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
results="$(mktemp)"
errors="$(mktemp)"
trap 'rm -f "$results" "$errors"' EXIT

go test -json "$@" >"$results" 2>"$errors"
status=$?

python3 "$here/test-report.py" "$results"
report=$?

if [ "$status" -ne 0 ] && [ "$report" -eq 0 ]; then
  # go test failed in a way the events did not show; say so rather than pass.
  echo "go test exited $status:"; cat "$errors"
  exit "$status"
fi
exit "$report"
