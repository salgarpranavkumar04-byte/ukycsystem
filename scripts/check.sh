#!/usr/bin/env bash
# The fast check: what a batch is verified with.
#
# scripts/verify.sh is the gate — every package, under the race detector, both
# build tags, the scans. It passed ten minutes during Sprint 1.9, which is long
# enough that running it per batch stops happening, and a check that stops
# happening is worse than a slower one that runs.
#
# So this is the per-batch check: the packages that actually changed, without
# the race detector, with gofmt and vet. It is meant to finish in under a
# minute. It is NOT a substitute for verify.sh before a commit that closes a
# day's work — it skips the race detector, the dev-tag suites and the scans.
#
#   scripts/check.sh              # packages with uncommitted changes
#   scripts/check.sh ./internal/domain/transfer/ ...
#   scripts/check.sh --all        # every package, still without -race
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

packages=()
case "${1:-}" in
  --all)
    packages=("./...")
    ;;
  "")
    # Packages holding a changed .go file, tracked or not. A changed migration
    # or test fixture pulls in its own package the same way.
    #
    # --untracked-files=all matters more than it looks. Without it git collapses
    # an untracked directory to a single line — "?? internal/tracing/" — which
    # matches no *.go pattern, so a brand-new package is silently not checked.
    # A new package is exactly the code most likely to be wrong.
    while IFS= read -r f; do
      case "$f" in
        services/api-gateway/*.go|services/api-gateway/*/*.go)
          dir="./$(dirname "${f#services/api-gateway/}")"
          packages+=("$dir")
          ;;
        services/api-gateway/migrations/*)
          # A migration is only meaningful against the schema tests.
          packages+=("./internal/schemacheck" "./internal/db")
          ;;
      esac
    done < <(git -C "$root" status --porcelain=v1 --untracked-files=all | awk '{print $NF}')
    if [ ${#packages[@]} -eq 0 ]; then
      echo "no changed Go packages; nothing to check (use --all to run everything)"
      exit 0
    fi
    # Unique, stable order.
    IFS=$'\n' read -r -d '' -a packages < <(printf '%s\n' "${packages[@]}" | sort -u && printf '\0')
    ;;
  *)
    packages=("$@")
    ;;
esac

# A changed migration pulls in the schema tests however the packages were
# chosen. Naming packages explicitly used to skip this, and twice in a row a
# batch added a state table and only found out at the daily verify.sh: the
# parity check lives in a package the migration did not change.
if git -C "$root" status --porcelain=v1 --untracked-files=all | awk '{print $NF}' | grep -q '^services/api-gateway/migrations/'; then
  case " ${packages[*]} " in
    *" ./... "*|*" ./internal/schemacheck "*|*" ./internal/schemacheck/ "*) ;;
    *)
      echo "a migration changed, so the schema tests are included"
      packages+=("./internal/schemacheck" "./internal/db")
      ;;
  esac
fi

printf 'checking:'; printf ' %s' "${packages[@]}"; printf '\n'

step "gofmt"
unformatted="$(cd "$svc" && gofmt -l . | grep -v '^generated/' || true)"
if [ -n "$unformatted" ]; then
  echo "not gofmt'd:"; echo "$unformatted"; exit 1
fi

step "go vet"
(cd "$svc" && go vet "${packages[@]}")

step "tests (no race detector)"
(cd "$svc" && "$root/scripts/go-test.sh" -count=1 "${packages[@]}")

printf '\ncheck: passed — this is not verify.sh. Run that before a commit that closes the day.\n'
