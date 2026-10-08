#!/usr/bin/env bash
# Issuance drill (Phase 1B, Sprint 1.5): the real binaries, as separate
# processes — a trust agent holding the registry_ops and trust_log keys, Bank
# A's own signing agent, the gateway with its stand-in providers — driven over
# the HTTP API. Bank A onboards a customer and issues a credential through its
# agent; Bank B verifies it from outside with `trustctl credential verify`,
# reading nothing but the registry's API; then a planned rotation, a CDD
# refresh, a declared compromise and a revocation each change the verdict as
# the design says.
#
#   scripts/drills/issuance.sh            # run, then clean up
#   KEEP=1 scripts/drills/issuance.sh     # leave the processes, database and directory
#
# Needs a local PostgreSQL where the current OS user may create databases,
# Valkey, jq, and the repository's .env for the roles' connection strings. It
# uses a throwaway database (DRILL_DB, default ukyc_drill_issuance) and
# directory (DRILL_DIR, default a new temp dir). API keys live in 0600 files
# under that directory and are never printed.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
svc="$root/services/api-gateway"
DB="${DRILL_DB:-ukyc_drill_issuance}"
DIR="${DRILL_DIR:-$(mktemp -d -t ukyc-issuance)}"
GW_PORT=18190 TRUST_PORT=18543 A_PORT=18544 B_PORT=18545
GW="http://localhost:$GW_PORT"
REGISTRY=drill-issuance
T="$DIR/bin/trustctl"

[ -f "$root/.env" ] || { echo "no .env: copy .env.example and fill it in"; exit 1; }
for tool in jq psql createdb dropdb curl uuidgen go; do command -v $tool > /dev/null || { echo "missing $tool"; exit 1; }; done

set -a; . "$root/.env"; set +a
retarget() { echo "$1" | sed "s#/[A-Za-z0-9_]*?#/$DB?#"; }
export ENV=dev APP_DSN="$(retarget "$APP_DSN")" POSTGRES_DSN="$(retarget "$POSTGRES_DSN")" MIGRATE_DSN="$(retarget "$MIGRATE_DSN")"
export AUDIT_DSN="$APP_DSN" TRUST_REGISTRY_ID=$REGISTRY
unset SECRETS_PATH TRUST_AGENT_URL INSTITUTION_AGENTS

pass=0 fail=0
check() { # check <name> <command...>
  local name=$1; shift
  if "$@" > /dev/null 2>&1; then pass=$((pass + 1)); echo "PASS  $name"; else fail=$((fail + 1)); echo "FAIL  $name"; fi
}
wait_for() { # wait_for <seconds> <command...>: until the command succeeds
  local n=$1; shift
  for _ in $(seq 1 "$n"); do "$@" > /dev/null 2>&1 && return 0; sleep 1; done
  return 1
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
gateway() { # gateway: (re)start the gateway from gateway.env
  [ -f "$DIR/gateway.pid" ] && { kill "$(cat "$DIR/gateway.pid")" 2> /dev/null || true; sleep 2; }
  ( env -i PATH="$PATH" HOME="$HOME" bash -c "set -a; . '$DIR/gateway.env'; set +a; exec '$DIR/bin/api-gateway-dev'" >> "$DIR/gateway.log" 2>&1 &
    echo $! > "$DIR/gateway.pid" )
  wait_for 30 curl -sf "$GW/healthz"
}
key_state() { api "$DIR/keys/bank-b.key" GET "/api/v1/trust/keys/$1" | jq -r "$2"; }
inst_id() { cat "$DIR/$1.id"; }
tenant() { cat "$DIR/$1.tenant"; }

echo "== setup: $DIR, database $DB"
mkdir -p "$DIR"/{bin,core,trust,bank-a,bank-b,blobs,policies}; mkdir -m 700 "$DIR/keys"
(cd "$svc" && go build -tags dev -o "$DIR/bin/api-gateway-dev" ./cmd/api-gateway-dev)
for b in signing-agent trustctl; do (cd "$svc" && go build -o "$DIR/bin/$b" "./cmd/$b"); done
dropdb --if-exists "$DB"; createdb "$DB"
psql -q -d "$DB" -v db="$DB" -f "$root/scripts/db-bootstrap.sql" > /dev/null
(cd "$svc" && go run ./cmd/migrate up > /dev/null)
"$DIR/bin/api-gateway-dev" seed-standin-issuer > /dev/null 2>&1
"$T" keyring digest --path "$DIR/core" > /dev/null 2>&1
OPS_PUB=$("$T" keyring platform --purpose registry_ops --path "$DIR/trust" 2> /dev/null | awk '/public key/{print $3}')
TL_PUB=$("$T" keyring platform --purpose trust_log --path "$DIR/trust" 2> /dev/null | awk '/public key/{print $3}')
"$T" pki dev --out "$DIR/pki" --agents trust,bank-a,bank-b > /dev/null 2>&1
export "$("$T" root init --path "$DIR/root" 2> /dev/null | grep -oE 'TRUST_ROOT_PUBKEYS=.*')"
export AGENT_CA=$DIR/pki/ca.pem CORE_TLS_CERT=$DIR/pki/core.pem CORE_TLS_KEY=$DIR/pki/core.key
agent trust $TRUST_PORT
for c in registry_ops:$OPS_PUB trust_log:$TL_PUB; do
  purpose=${c%%:*}; pub=${c#*:}
  "$T" root certify --registry $REGISTRY --purpose "$purpose" --key-id "platform/$purpose/v1" --public-key "$pub" \
    --not-before-seq 1 --valid-days 30 --path "$DIR/root" --out "$DIR/cert-$purpose.json" > /dev/null
  "$T" registry certify --registry $REGISTRY --in "$DIR/cert-$purpose.json" --path "$DIR/core" \
    --agent-url https://127.0.0.1:$TRUST_PORT > /dev/null
done
check "the root certifies the trust agent's registry_ops and trust_log keys" test \
  "$(grep -c registry-entry "$DIR/trust/signing-log.jsonl")" -ge 2
{ echo "ENV=dev"; echo "PORT=$GW_PORT"; echo "POSTGRES_DSN=$POSTGRES_DSN"; echo "VALKEY_ADDR=${VALKEY_ADDR:-localhost:6379}"
  echo "LOG_LEVEL=info"; echo "SECRETS_PATH=$DIR/core"; echo "BLOB_PATH=$DIR/blobs"; echo "POLICY_PATH=$DIR/policies"
  echo "TRUST_REGISTRY_ID=$REGISTRY"; echo "TRUST_ROOT_PUBKEYS=$TRUST_ROOT_PUBKEYS"; echo "TRUST_AGENT_URL=https://127.0.0.1:$TRUST_PORT"
  echo "AGENT_CA=$AGENT_CA"; echo "CORE_TLS_CERT=$CORE_TLS_CERT"; echo "CORE_TLS_KEY=$CORE_TLS_KEY"; } > "$DIR/gateway.env"
chmod 600 "$DIR/gateway.env"
gateway
check "the gateway serves the registry" curl -sf "$GW/healthz"
mint --platform governance drill-governance "$DIR/keys/gov.key"

echo "== Bank A (issuer) and Bank B (relier), each registered through its own agent"
register() { # register <bank> <port> <key purposes to register>
  local b=$1 port=$2 purposes=$3 admin_pub reg nonce sig
  "$T" agent keygen --name "$b" --path "$DIR/$b" --purposes "institution_admin${purposes:+,$purposes}" > "$DIR/$b-keygen.txt"
  admin_pub=$(awk '/institution_admin/{getline; print $2}' "$DIR/$b-keygen.txt")
  reg=$(gov POST /api/v1/admin/institutions "$(jq -nc --arg b "$b" --arg pub "$admin_pub" \
    '{legal_entity_ref:("LEI-ISSUE-"+$b), display_name:("Drill "+$b), environment:"dev", admin_key_id:($b+".institution_admin.v1"),
      admin_public_key:$pub, can_issue:true, can_rely:true}')")
  jq -r .institution_id <<< "$reg" > "$DIR/$b.id"; jq -r .tenant_id <<< "$reg" > "$DIR/$b.tenant"; nonce=$(jq -r .nonce <<< "$reg")
  agent "$b" "$port" "$(inst_id "$b")"
  sig=$("$T" agent prove-admin --agent-url https://127.0.0.1:$port --agent-name "$b" --institution "$(inst_id "$b")" \
    --admin-key-id "$b.institution_admin.v1" --nonce "$nonce")
  gov POST "/api/v1/admin/institutions/$(inst_id "$b")/verification" "$(jq -nc --arg n "$nonce" --arg s "$sig" '{nonce:$n, signature:$s}')" > /dev/null
  gov POST "/api/v1/admin/institutions/$(inst_id "$b")/activate" '{"can_issue":true,"can_rely":true}' > /dev/null
  mint "$(tenant "$b")" issuer_admin "drill-$b" "$DIR/keys/$b.key"
  for p in ${purposes//,/ }; do
    UKYC_API_KEY=$(cat "$DIR/keys/$b.key") "$T" key register --gateway "$GW" --agent-url https://127.0.0.1:$port --agent-name "$b" \
      --institution "$(inst_id "$b")" --admin-key-id "$b.institution_admin.v1" --key-id "$b.$p.v1" --valid-days 180 > /dev/null
    gov POST "/api/v1/admin/trust/keys/$b.$p.v1/activate" > /dev/null
  done
}
register bank-a $A_PORT credential_signing,status_signing
register bank-b $B_PORT ""
mint "$(tenant bank-b)" relier drill-bank-b "$DIR/keys/bank-b.key"
mint "$(tenant bank-a)" onboarding drill-bank-a-onboarding "$DIR/keys/bank-a-onboarding.key"
check "Bank A's credential and status keys are ACTIVE" test \
  "$(key_state bank-a.credential_signing.v1 .state) $(key_state bank-a.status_signing.v1 .state)" = "ACTIVE ACTIVE"

# The gateway learns Bank A's agent and policy, and restarts: an operator
# configuring a bank the registry has just admitted. Bank A's policy is the
# development one, with a CDD refresh judged as initial onboarding is.
# A CDD refresh judged as initial onboarding is: the same context, anchored.
# The insertion point is the end of the onboarding block — the next key at the
# left margin — rather than any particular comment, so adding a section to the
# fixture does not silently produce an invalid policy here.
sed "s/0192f000-0000-7000-8000-00000000a001/$(inst_id bank-a)/" "$svc/internal/domain/policy/testdata/policy-dev.yaml" |
  awk '/^onboarding:$/ { inside = 1 }
       /^[a-z_]+:/ && !/^onboarding:$/ && inside { print "  cdd_refresh: *context"; inside = 0 }
       { sub(/^  initial:$/, "  initial: \\&context"); print }
       END { if (inside) print "  cdd_refresh: *context" }' > "$DIR/policies/bank-a.yaml"
"$T" keyring init --institution "$(inst_id bank-a)" --path "$DIR/core" > /dev/null 2>&1
echo "INSTITUTION_AGENTS=$(inst_id bank-a)=bank-a@https://127.0.0.1:$A_PORT" >> "$DIR/gateway.env"
gateway
check "the gateway restarts reaching Bank A's own agent" curl -sf "$GW/healthz"

echo "== Bank A onboards a customer and issues through its agent"
session_is() { [ "$(api "$DIR/keys/bank-a-onboarding.key" GET "/api/v1/verification-sessions/$1" | jq -r "$2")" = "$3" ]; }
onboard() { # onboard <create body>: prints the VERIFIED session's id
  local s k="$DIR/keys/bank-a-onboarding.key"
  s=$(api "$k" POST /api/v1/verification-sessions "$1" | jq -r .session_id)
  api "$k" POST "/api/v1/verification-sessions/$s/consents" \
    '{"consent_type":"SOURCE_DOCUMENT_FETCH","text_version":"fetch-v1","valid_until":"2099-01-01T00:00:00Z"}' > /dev/null
  api "$k" POST "/api/v1/verification-sessions/$s/ovd-sources" '{"subject_ref":"fx-pass-001","document_type":"DRIVING_LICENCE"}' > /dev/null
  wait_for 60 session_is "$s" .waiting_for CAPTURE
  api "$k" POST "/api/v1/verification-sessions/$s/captures" \
    "$(jq -nc --arg c "fx-pass-001:capture:$(uuidgen | tr '[:upper:]' '[:lower:]')" '{capture_ref:$c}')" > /dev/null
  wait_for 60 session_is "$s" .state VERIFIED
  echo "$s"
}
job_done() { [ "$(api "$DIR/keys/bank-a.key" GET "/api/v1/issuance-jobs/$1" | jq -r .state)" = COMPLETED ]; }
issue() { # issue <session>: prints the credential id, its view kept as credential-<id>.json
  local job cred
  job=$(api "$DIR/keys/bank-a.key" POST "/api/v1/verification-sessions/$1/issuance-jobs" | jq -r .issuance_job_id)
  wait_for 90 job_done "$job"
  cred=$(api "$DIR/keys/bank-a.key" GET "/api/v1/issuance-jobs/$job" | jq -r .credential_id)
  api "$DIR/keys/bank-a.key" GET "/api/v1/credentials/$cred" > "$DIR/credential-$cred.json"
  echo "$cred"
}
S1=$(onboard '{"subtype":"INITIAL"}')
BLOCK=$(api "$DIR/keys/bank-a-onboarding.key" GET "/api/v1/verification-sessions/$S1" | jq -r .block_id)
C1=$(issue "$S1")
check "the credential is issued" test -s "$DIR/credential-$C1.json"
check "Bank A's own agent signed it" grep -q 'ukyc/credential/v1' "$DIR/bank-a/signing-log.jsonl"
check "the registry logged a digest of it, and nothing else" test "$(api "$DIR/keys/bank-b.key" GET \
  '/api/v1/trust/registry/entries?after_seq=0&limit=100' | jq -r '[.entries[] | select(.entry_type == "CREDENTIAL_LOGGED")][0].body | keys | join(",")')" = \
  "credential_digest,credential_schema_version,issuer_institution_id,key_id"

echo "== Bank B verifies from outside, with the registry's API alone"
verify() { # verify <credential id> [env]
  UKYC_API_KEY=$(cat "$DIR/keys/bank-b.key") "$T" credential verify --gateway "$GW" --registry $REGISTRY \
    --credential "$DIR/credential-$1.json" --env "${2:-dev}" --state "$DIR/bank-b-verifier.json"
}
says() { [ "$(verify "$1" | jq -r "$2")" = "$3" ]; } # says <credential> <jq> <expected>
check "the credential is VALID, its list anchored and ACTIVE, within its validity" wait_for 90 says "$C1" \
  '.verdict + " " + .status_verdict + " " + .status + " " + .validity' "VALID VALID ACTIVE WITHIN"
check "... issued by Bank A under its first key" says "$C1" '.issuer_institution_id + " " + .key_id' \
  "$(inst_id bank-a) bank-a.credential_signing.v1"
check "Bank B's verifier kept the checkpoint it accepted" test "$(jq -r '.accepted.TreeSize > 0' "$DIR/bank-b-verifier.json")" = true

echo "== a planned rotation at Bank A (§26.1)"
"$T" agent keygen --name bank-a --path "$DIR/bank-a" --purposes credential_signing > /dev/null
kill -HUP "$(cat "$DIR/bank-a-agent.pid")"; sleep 1
UKYC_API_KEY=$(cat "$DIR/keys/bank-a.key") "$T" key register --gateway "$GW" --agent-url https://127.0.0.1:$A_PORT --agent-name bank-a \
  --institution "$(inst_id bank-a)" --admin-key-id bank-a.institution_admin.v1 --key-id bank-a.credential_signing.v2 \
  --previous bank-a.credential_signing.v1 > /dev/null
gov POST /api/v1/admin/trust/keys/bank-a.credential_signing.v2/activate '{"reason_code":"PLANNED_ROTATION"}' > /dev/null
check "the first key is RETIRING" test "$(key_state bank-a.credential_signing.v1 .state)" = RETIRING
check "what the first key signed stays VALID" wait_for 60 says "$C1" .verdict VALID

echo "== a CDD refresh re-issues under the new key (§14.5)"
S2=$(onboard "$(jq -nc --arg b "$BLOCK" '{subtype:"CDD_REFRESH", block_id:$b}')")
C2=$(issue "$S2")
check "the new credential is VALID, under the new key" wait_for 90 says "$C2" '.verdict + " " + .key_id' "VALID bank-a.credential_signing.v2"
check "it continues the lineage and supersedes the first" test "$(jq -r .supersedes "$DIR/credential-$C2.json")" = "$C1"
check "the first shows SUPERSEDED in Bank A's list" wait_for 90 says "$C1" .status SUPERSEDED

echo "== a declared compromise of the new key"
since=$(key_state bank-a.credential_signing.v2 .registered_log_seq)
gov POST /api/v1/admin/trust/keys/bank-a.credential_signing.v2/compromise "{\"compromised_since_log_seq\":$since}" > /dev/null
# A relier sees the compromise once a checkpoint covers it: within the
# registry's 60 s interval and the sweep that issues it.
check "what the compromised key signed is SUSPECT" wait_for 90 says "$C2" '.verdict + " " + .reasons[0]' "SUSPECT KEY_COMPROMISE_WINDOW"
check "what the first key signed is still VALID" says "$C1" .verdict VALID

echo "== Bank A revokes"
api "$DIR/keys/bank-a.key" POST "/api/v1/credentials/$C2/revoke" '{"reason_code":"KEY_COMPROMISE_REISSUED"}' > /dev/null
check "Bank B sees it REVOKED in the next list" wait_for 90 says "$C2" .status REVOKED

echo "== what Bank B refuses"
jq '.envelope.signed_bytes |= (.[0:40] + (if .[40:41] == "A" then "B" else "A" end) + .[41:])' "$DIR/credential-$C1.json" \
  > "$DIR/credential-tampered.json"
check "a credential with one character changed is INVALID" says tampered .verdict INVALID
check "a dev credential, to a test verifier, is INVALID" test "$(verify "$C1" test | jq -r '.verdict + " " + .reasons[0]')" = \
  "INVALID CRED_ENV_MISMATCH"

echo "== reconciled from outside (T-SIG-15)"
check "the registry verifies against the pinned root" "$T" registry verify --registry $REGISTRY
check "the trust agent's receipts reconcile clean" "$T" registry reconcile --registry $REGISTRY \
  --agent-url https://127.0.0.1:$TRUST_PORT --agent-name trust
check "Bank A's agent reconciles clean: every credential and list it signed is in the registry" "$T" registry reconcile \
  --registry $REGISTRY --institution "$(inst_id bank-a)" --agent-url https://127.0.0.1:$A_PORT --agent-name bank-a

echo "== $pass passed, $fail failed"
[ "$fail" -eq 0 ]
