#!/usr/bin/env bash
# Starts a development OpenBao with the transit engine enabled, and prints the
# two variables the transit tests need.
#
#   eval "$(scripts/bao-dev.sh)"       # start it and export BAO_ADDR/BAO_TOKEN
#   scripts/bao-dev.sh --stop
#
# It is a *development* server: in-memory, unsealed, one root token, plain HTTP.
# NewTransit refuses plain HTTP unless ENV=dev, which is what keeps this
# convenience from reaching anything real.
set -euo pipefail

addr="http://127.0.0.1:8200"
token="ukyc-dev-root"
log="${TMPDIR:-/tmp}/ukyc-bao-dev.log"

if [ "${1:-}" = "--stop" ]; then
  pkill -f "bao server -dev" 2>/dev/null || true
  echo "# stopped" >&2
  exit 0
fi

if ! command -v bao >/dev/null; then
  echo "bao is not installed: brew install openbao" >&2
  exit 1
fi

if ! curl -fsS "$addr/v1/sys/health" >/dev/null 2>&1; then
  BAO_DEV_ROOT_TOKEN_ID="$token" nohup bao server -dev -dev-listen-address=127.0.0.1:8200 >"$log" 2>&1 &
  for _ in $(seq 1 40); do
    curl -fsS "$addr/v1/sys/health" >/dev/null 2>&1 && break
    sleep 0.25
  done
  echo "# started a development OpenBao; log: $log" >&2
fi

# Idempotent: already-enabled is not an error worth stopping for.
curl -fsS -H "X-Vault-Token: $token" -X POST -d '{"type":"transit"}' \
  "$addr/v1/sys/mounts/transit" >/dev/null 2>&1 || true

echo "export BAO_ADDR=$addr"
echo "export BAO_TOKEN=$token"
