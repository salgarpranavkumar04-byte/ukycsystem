#!/usr/bin/env bash
# Trust-registry drill (Phase 1B, Sprint 1.4): the real binaries, as separate
# processes — a trust agent, two banks' signing agents, the gateway — driven by
# trustctl and the HTTP API, then attacked.
#
#   scripts/drills/trust-registry.sh            # run, then clean up
#   KEEP=1 scripts/drills/trust-registry.sh     # leave the processes, database and directory
#
# Needs a local PostgreSQL where the current OS user may create databases (and
# is a superuser: the last check rewrites a row behind the append-only
# triggers), Valkey, jq, and the repository's .env for the roles' connection
# strings. It uses a throwaway database (DRILL_DB, default ukyc_drill) and
# directory (DRILL_DIR, default a new temp dir). API keys live in 0600 files
# under that directory and are never printed.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
svc="$root/services/api-gateway"
DB="${DRILL_DB:-ukyc_drill}"
DIR="${DRILL_DIR:-$(mktemp -d -t ukyc-drill)}"
GW_PORT=18090 TRUST_PORT=18443 A_PORT=18444 B_PORT=18445
GW="http://localhost:$GW_PORT"
REGISTRY=drill-registry
T="$DIR/bin/trustctl"

[ -f "$root/.env" ] || { echo "no .env: copy .env.example and fill it in"; exit 1; }
for tool in jq psql createdb dropdb curl uuidgen go; do command -v $tool > /dev/null || { echo "missing $tool"; exit 1; }; done

set -a; . "$root/.env"; set +a
retarget() { echo "$1" | sed "s#/[A-Za-z0-9_]*?#/$DB?#"; }
export ENV=dev APP_DSN="$(retarget "$APP_DSN")" POSTGRES_DSN="$(retarget "$POSTGRES_DSN")" MIGRATE_DSN="$(retarget "$MIGRATE_DSN")"
export AUDIT_DSN="$APP_DSN" TRUST_REGISTRY_ID=$REGISTRY
unset SECRETS_PATH TRUST_AGENT_URL

pass=0 fail=0
check() { # check <name> <command...>
  local name=$1; shift
  if "$@" > /dev/null 2>&1; then pass=$((pass + 1)); echo "PASS  $name"; else fail=$((fail + 1)); echo "FAIL  $name"; fi
}
# fails_with <pattern> <command...>: the command fails, and says why.
fails_with() {
  local pattern=$1 out; shift
  if out=$("$@" 2>&1); then return 1; fi
  grep -q -- "$pattern" <<< "$out"
}

cleanup() {
  for p in "$DIR"/*.pid; do [ -f "$p" ] && kill "$(cat "$p")" 2> /dev/null || true; done
  if [ "${KEEP:-}" != 1 ]; then sleep 1; dropdb --if-exists "$DB" 2> /dev/null || true; rm -rf "$DIR"; fi
}
trap cleanup EXIT

api() { # api <keyfile> <METHOD> <path> [json]
  local k body; k=$(cat "$1"); body=${4-}; [ -z "$body" ] && body='{}'
  if [ "$2" = GET ]; then curl -s -H "Authorization: Bearer $k" "$GW$3"
  else curl -s -X "$2" -H "Authorization: Bearer $k" -H "Idempotency-Key: drill-$(uuidgen)" \
    -H 'Content-Type: application/json' --data-binary "$body" "$GW$3"; fi
}
gov() { api "$DIR/keys/gov.key" "$@"; }
mint() { # mint <--platform | tenant id> <roles> <label> <keyfile>
  local who=(--tenant "$1"); [ "$1" = --platform ] && who=(--platform)
  ( umask 077; "$T" principal create "${who[@]}" --roles "$2" --label "$3" 2> /dev/null | grep -oE 'ukyc_[a-z]+_[A-Za-z0-9_]+' > "$4" )
  [ -s "$4" ]
}
agent() { # agent <name> <port> [institution id]
  local name=$1 port=$2 inst=${3-} mode=institution keyring=$DIR/$1
  [ "$name" = trust ] && mode=trust
  ( AGENT_MODE=$mode AGENT_INSTITUTION_ID=$inst AGENT_KEYRING_NAME=$name AGENT_SECRETS_PATH=$keyring \
    AGENT_LISTEN=127.0.0.1:$port AGENT_TLS_CERT=$DIR/pki/agent-$name.pem AGENT_TLS_KEY=$DIR/pki/agent-$name.key \
    AGENT_CLIENT_CA=$DIR/pki/ca.pem AGENT_LOG_PATH=$keyring/signing-log.jsonl AGENT_RELOAD_INTERVAL=5s \
    nohup "$DIR/bin/signing-agent" > "$DIR/$name-agent.log" 2>&1 & echo $! > "$DIR/$name-agent.pid" )
  sleep 1
}
key_state() { api "$DIR/keys/reader.key" GET "/api/v1/trust/keys/$1" | jq -r "$2"; }

echo "== setup: $DIR, database $DB"
mkdir -p "$DIR"/{bin,core,trust,bank-a,bank-b,blobs,policies}; mkdir -m 700 "$DIR/keys"
for b in api-gateway signing-agent trustctl; do (cd "$svc" && go build -o "$DIR/bin/$b" "./cmd/$b"); done
cp "$svc/internal/domain/policy/testdata/policy-dev.yaml" "$DIR/policies/"
dropdb --if-exists "$DB"; createdb "$DB"
psql -q -d "$DB" -v db="$DB" -f "$root/scripts/db-bootstrap.sql" > /dev/null
(cd "$svc" && go run ./cmd/migrate up > /dev/null)
"$T" keyring digest --path "$DIR/core" > /dev/null 2>&1
OPS_PUB=$("$T" keyring platform --purpose registry_ops --path "$DIR/trust" 2> /dev/null | awk '/public key/{print $3}')
"$T" pki dev --out "$DIR/pki" --agents trust,bank-a,bank-b > /dev/null 2>&1
export "$("$T" root init --path "$DIR/root" 2> /dev/null | grep -oE 'TRUST_ROOT_PUBKEYS=.*')"
export AGENT_CA=$DIR/pki/ca.pem CORE_TLS_CERT=$DIR/pki/core.pem CORE_TLS_KEY=$DIR/pki/core.key
agent trust $TRUST_PORT
"$T" root certify --registry $REGISTRY --purpose registry_ops --key-id platform/registry_ops/v1 --public-key "$OPS_PUB" \
  --not-before-seq 1 --valid-days 30 --path "$DIR/root" --out "$DIR/cert-ops.json" > /dev/null
"$T" registry certify --registry $REGISTRY --in "$DIR/cert-ops.json" --path "$DIR/core" --agent-url https://127.0.0.1:$TRUST_PORT > /dev/null
check "the registry's first entry is signed in the trust agent" grep -q registry-entry "$DIR/trust/signing-log.jsonl"
{ echo "ENV=dev"; echo "PORT=$GW_PORT"; echo "POSTGRES_DSN=$POSTGRES_DSN"; echo "VALKEY_ADDR=${VALKEY_ADDR:-localhost:6379}"
  echo "LOG_LEVEL=info"; echo "SECRETS_PATH=$DIR/core"; echo "BLOB_PATH=$DIR/blobs"; echo "POLICY_PATH=$DIR/policies"
  echo "TRUST_REGISTRY_ID=$REGISTRY"; echo "TRUST_ROOT_PUBKEYS=$TRUST_ROOT_PUBKEYS"; echo "TRUST_AGENT_URL=https://127.0.0.1:$TRUST_PORT"
  echo "AGENT_CA=$AGENT_CA"; echo "CORE_TLS_CERT=$CORE_TLS_CERT"; echo "CORE_TLS_KEY=$CORE_TLS_KEY"; } > "$DIR/gateway.env"
chmod 600 "$DIR/gateway.env"
( env -i PATH="$PATH" HOME="$HOME" bash -c "set -a; . '$DIR/gateway.env'; set +a; exec '$DIR/bin/api-gateway'" > "$DIR/gateway.log" 2>&1 &
  echo $! > "$DIR/gateway.pid" )
for _ in $(seq 1 30); do curl -sf "$GW/healthz" > /dev/null && break; sleep 1; done
check "the gateway serves" curl -sf "$GW/healthz"
mint --platform governance drill-governance "$DIR/keys/gov.key"

echo "== two banks, each through its own agent"
# Bank ids live in files: macOS ships bash 3.2, without associative arrays.
inst_id() { cat "$DIR/$1.id"; }
tenant() { cat "$DIR/$1.tenant"; }
onboard() { # onboard <bank> <port>
  local b=$1 port=$2 admin_pub reg nonce sig
  "$T" agent keygen --name "$b" --path "$DIR/$b" --purposes institution_admin,credential_signing > "$DIR/$b-keygen.txt"
  admin_pub=$(awk '/institution_admin/{getline; print $2}' "$DIR/$b-keygen.txt")
  reg=$(gov POST /api/v1/admin/institutions "$(jq -nc --arg b "$b" --arg pub "$admin_pub" \
    '{legal_entity_ref:("LEI-DRILL-"+$b), display_name:("Drill "+$b), environment:"dev", admin_key_id:($b+".institution_admin.v1"),
      admin_public_key:$pub, can_issue:true, can_rely:true}')")
  jq -r .institution_id <<< "$reg" > "$DIR/$b.id"; jq -r .tenant_id <<< "$reg" > "$DIR/$b.tenant"; nonce=$(jq -r .nonce <<< "$reg")
  agent "$b" "$port" "$(inst_id "$b")"
  sig=$("$T" agent prove-admin --agent-url https://127.0.0.1:$port --agent-name "$b" --institution "$(inst_id "$b")" \
    --admin-key-id "$b.institution_admin.v1" --nonce "$nonce")
  gov POST "/api/v1/admin/institutions/$(inst_id "$b")/verification" "$(jq -nc --arg n "$nonce" --arg s "$sig" '{nonce:$n, signature:$s}')" > /dev/null
  gov POST "/api/v1/admin/institutions/$(inst_id "$b")/activate" '{"can_issue":true,"can_rely":true}' > "$DIR/$b-approved.json"
  mint "$(tenant "$b")" issuer_admin "drill-$b" "$DIR/keys/$b.key"
  UKYC_API_KEY=$(cat "$DIR/keys/$b.key") "$T" key register --gateway "$GW" --agent-url https://127.0.0.1:$port --agent-name "$b" \
    --institution "$(inst_id "$b")" --admin-key-id "$b.institution_admin.v1" --key-id "$b.credential_signing.v1" --valid-days 180 > /dev/null
  gov POST "/api/v1/admin/trust/keys/$b.credential_signing.v1/activate" > /dev/null
}
onboard bank-a $A_PORT
onboard bank-b $B_PORT
mint "$(tenant bank-b)" onboarding drill-reader "$DIR/keys/reader.key"
for b in bank-a bank-b; do
  check "$b is ACTIVE, proven by its own agent" test "$(jq -r .state "$DIR/$b-approved.json")" = ACTIVE
  check "$b's credential key is ACTIVE" test "$(key_state "$b.credential_signing.v1" .state)" = ACTIVE
done

bank() { # bank <name> <port> [admin key version]: flags to reach a bank's agent as itself
  echo "--agent-url https://127.0.0.1:$2 --agent-name $1 --institution $(inst_id "$1") --admin-key-id $1.institution_admin.v${3:-1}"
}

echo "== a planned rotation at bank A (§26.1)"
"$T" agent keygen --name bank-a --path "$DIR/bank-a" --purposes credential_signing > /dev/null
kill -HUP "$(cat "$DIR/bank-a-agent.pid")"; sleep 1
# shellcheck disable=SC2046
UKYC_API_KEY=$(cat "$DIR/keys/bank-a.key") "$T" key register --gateway "$GW" $(bank bank-a $A_PORT) \
  --key-id bank-a.credential_signing.v2 --previous bank-a.credential_signing.v1 > /dev/null
gov POST /api/v1/admin/trust/keys/bank-a.credential_signing.v2/activate '{"reason_code":"PLANNED_ROTATION"}' > /dev/null
check "the old key is RETIRING, succeeded by the new" test "$(key_state bank-a.credential_signing.v1 '.state + " " + .successor_key_id')" = "RETIRING bank-a.credential_signing.v2"
check "the new key is ACTIVE the position after" test "$(key_state bank-a.credential_signing.v2 .activated_log_seq)" = \
  "$(( $(key_state bank-a.credential_signing.v1 .retiring_log_seq) + 1 ))"
# shellcheck disable=SC2046
UKYC_API_KEY=$(cat "$DIR/keys/bank-a.key") "$T" key revoke --gateway "$GW" $(bank bank-a $A_PORT) \
  --key-id bank-a.credential_signing.v1 --reason SUPERSEDED > /dev/null
check "bank A revokes its old key on its own co-signature" test "$(key_state bank-a.credential_signing.v1 .revocation_reason)" = SUPERSEDED

echo "== bank A replaces its admin key (§26.2), then suspends itself (§30.1)"
"$T" agent keygen --name bank-a --path "$DIR/bank-a" --purposes institution_admin,status_signing > /dev/null
kill -HUP "$(cat "$DIR/bank-a-agent.pid")"; sleep 1
# shellcheck disable=SC2046
UKYC_API_KEY=$(cat "$DIR/keys/bank-a.key") "$T" key register --gateway "$GW" $(bank bank-a $A_PORT) \
  --key-id bank-a.institution_admin.v2 --previous bank-a.institution_admin.v1 > /dev/null
gov POST /api/v1/admin/trust/keys/bank-a.institution_admin.v2/activate '{"reason_code":"PLANNED_ROTATION"}' > /dev/null
check "the new admin key is ACTIVE, replacing the first" test "$(key_state bank-a.institution_admin.v2 '.state + " " + .previous_key_id')" = "ACTIVE bank-a.institution_admin.v1"
# shellcheck disable=SC2046
check "the replaced admin key no longer co-signs" fails_with 'co-signature does not verify' env UKYC_API_KEY="$(cat "$DIR/keys/bank-a.key")" \
  "$T" key register --gateway "$GW" $(bank bank-a $A_PORT 1) --key-id bank-a.status_signing.v1
# shellcheck disable=SC2046
UKYC_API_KEY=$(cat "$DIR/keys/bank-a.key") "$T" key register --gateway "$GW" $(bank bank-a $A_PORT 2) --key-id bank-a.status_signing.v1 > /dev/null
check "the new admin key co-signs" test "$(key_state bank-a.status_signing.v1 .state)" = REGISTERED
# shellcheck disable=SC2046
check "bank A suspends itself, co-signed in its agent" env UKYC_API_KEY="$(cat "$DIR/keys/bank-a.key")" \
  "$T" institution suspend --gateway "$GW" $(bank bank-a $A_PORT 2 | sed 's/ --admin-key-id [^ ]*//') --reason SUSPECTED_KEY_MISUSE
check "... and governance reinstates it" test "$(gov POST "/api/v1/admin/institutions/$(inst_id bank-a)/reinstate" \
  '{"reason_code":"INVESTIGATION_CLOSED"}' | jq -r .state)" = ACTIVE

echo "== a key compromise at bank B"
"$T" agent disable-key --name bank-b --purpose credential_signing --version 1 --path "$DIR/bank-b" > /dev/null 2>&1
"$T" agent keygen --name bank-b --path "$DIR/bank-b" --purposes credential_signing > /dev/null
kill -HUP "$(cat "$DIR/bank-b-agent.pid")"; sleep 1
# shellcheck disable=SC2046
check "the agent will not use the key its operator disabled" fails_with 'holds no key "bank-b.credential_signing.v1"' env UKYC_API_KEY="$(cat "$DIR/keys/bank-b.key")" \
  "$T" key register --gateway "$GW" $(bank bank-b $B_PORT) --key-id bank-b.credential_signing.v2 --previous bank-b.credential_signing.v1
since=$(key_state bank-b.credential_signing.v1 .registered_log_seq)
gov POST /api/v1/admin/trust/keys/bank-b.credential_signing.v1/compromise "{\"compromised_since_log_seq\":$since}" > /dev/null
# shellcheck disable=SC2046
UKYC_API_KEY=$(cat "$DIR/keys/bank-b.key") "$T" key register --gateway "$GW" $(bank bank-b $B_PORT) \
  --key-id bank-b.credential_signing.v2 --previous bank-b.credential_signing.v1 > /dev/null
# The emergency path waits (P2.9): a successor no predecessor vouched for
# activates only once the registry has moved on by the delay it was registered
# under, so a stolen admin key cannot install a key and sign with it at once.
check "the replacement cannot activate before its delay" test "$(gov POST /api/v1/admin/trust/keys/bank-b.credential_signing.v2/activate \
  '{"reason_code":"EMERGENCY_REPLACEMENT"}' | grep -c 'emergency path')" -ge 1
# The registry moves on: governance holds bank B while the compromise is
# investigated, and bank A's own review runs alongside.
for b in bank-b bank-a; do
  gov POST "/api/v1/admin/institutions/$(inst_id $b)/suspend" '{"reason_code":"SUSPECTED_KEY_MISUSE"}' > /dev/null
  gov POST "/api/v1/admin/institutions/$(inst_id $b)/reinstate" '{"reason_code":"INVESTIGATION_CLOSED"}' > /dev/null
done
gov POST /api/v1/admin/trust/keys/bank-b.credential_signing.v2/activate '{"reason_code":"EMERGENCY_REPLACEMENT"}' > /dev/null
check "the compromised key is REVOKED from its registration" test "$(key_state bank-b.credential_signing.v1 '.revocation_reason + " " + (.compromised_since_log_seq|tostring)')" = "COMPROMISED $since"
check "the replacement is ACTIVE, naming its revoked predecessor" test "$(key_state bank-b.credential_signing.v2 '.state + " " + .previous_key_id')" = "ACTIVE bank-b.credential_signing.v1"
check "... on the emergency path, as the registry itself records" test "$(key_state bank-b.credential_signing.v2 .emergency_path)" = true

echo "== verified and reconciled from outside"
check "the registry verifies against the pinned root" "$T" registry verify --registry $REGISTRY
check "the trust agent reconciles clean" "$T" registry reconcile --registry $REGISTRY --agent-url https://127.0.0.1:$TRUST_PORT --agent-name trust
for b in bank-a:$A_PORT bank-b:$B_PORT; do
  name=${b%%:*}; port=${b##*:}
  check "$name's own agent reconciles clean (§21.4)" "$T" registry reconcile --registry $REGISTRY --institution "$(inst_id "$name")" \
    --agent-url https://127.0.0.1:$port --agent-name "$name"
done

echo "== attacks"
mkdir -p "$DIR/copy/platform"; cp -R "$DIR/trust/platform/registry_ops" "$DIR/copy/platform/"; cp -R "$DIR/core/digest" "$DIR/copy/"
TL_PUB=$("$T" keyring platform --purpose trust_log --path "$DIR/copy" 2> /dev/null | awk '/public key/{print $3}')
"$T" root certify --registry $REGISTRY --purpose trust_log --key-id platform/trust_log/v1 --public-key "$TL_PUB" \
  --not-before-seq 1 --valid-days 30 --path "$DIR/root" --out "$DIR/cert-tl.json" > /dev/null
"$T" registry certify --registry $REGISTRY --in "$DIR/cert-tl.json" --path "$DIR/copy" --agent-url '' > /dev/null
check "an entry signed with a copy of the registry key still verifies" "$T" registry verify --registry $REGISTRY
check "... and reconciliation reports it as critical" fails_with 'CRITICAL RECORD_WITHOUT_SIGNATURE' "$T" registry reconcile --registry $REGISTRY \
  --agent-url https://127.0.0.1:$TRUST_PORT --agent-name trust
psql -q -d "$DB" -v ON_ERROR_STOP=1 > /dev/null <<SQL
BEGIN;
ALTER TABLE registry_entries DISABLE TRIGGER USER;
UPDATE registry_entries SET body = replace(body::text, '"Drill bank-a"', '"Drill bank-EVIL"')::jsonb
 WHERE registry_id = '$REGISTRY' AND entry_type = 'INSTITUTION_REGISTERED';
ALTER TABLE registry_entries ENABLE TRIGGER USER;
COMMIT;
SQL
check "a rewritten entry fails verification" fails_with 'does not hash to its recorded digest' "$T" registry verify --registry $REGISTRY

echo "== $pass passed, $fail failed"
[ "$fail" -eq 0 ]
