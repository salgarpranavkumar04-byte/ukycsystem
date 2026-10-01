#!/usr/bin/env bash
# Change drill (Phase 1B, Sprint 1.8): the real binaries, as separate processes —
# a trust agent holding the registry_ops, trust_log and presentation_binding
# keys, Bank A's own signing agent, the gateway with its stand-in providers —
# driven over the HTTP API, with the gateway's own timers doing the platform's
# work.
#
# This drill picks up where the reuse one ends: Bank B has onboarded its
# customer on Bank A's credential, so a reliance exists. Then the customer's
# details change at Bank A — and the whole of Sprint 1.8 follows. Bank A
# re-verifies, appends a block version and issues a successor; the platform
# alone resolves who relied on the old answer; Bank B finds the news in its
# inbox, collects the successor under the permission its customer gave,
# verifies it for itself, and says what it did. Bank A learns none of it.
#
# Then the ends: a relier that never answers, and a change without the holder's
# standing permission.
#
#   scripts/drills/change.sh            # run, then clean up
#   KEEP=1 scripts/drills/change.sh     # leave the processes, database and directory
#
# Needs a local PostgreSQL where the current OS user may create databases,
# Valkey, jq, and the repository's .env for the roles' connection strings. It
# uses a throwaway database (DRILL_DB, default ukyc_drill_reuse) and directory
# (DRILL_DIR, default a new temp dir). API keys live in 0600 files under that
# directory and are never printed.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
svc="$root/services/api-gateway"
DB="${DRILL_DB:-ukyc_drill_change}"
DIR="${DRILL_DIR:-$(mktemp -d -t ukyc-change)}"
GW_PORT=18490 TRUST_PORT=18843 A_PORT=18844 B_PORT=18845
GW="http://localhost:$GW_PORT"
REGISTRY=drill-change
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
db_is() { # db_is <sql> <expected>: what the database says, as the drill checks it
  [ "$(psql -q -d "$DB" -At -c "$1")" = "$2" ]
}
wait_for() { # wait_for <seconds> <command...>: until the command succeeds
  local n=$1; shift
  for _ in $(seq 1 "$n"); do "$@" > /dev/null 2>&1 && return 0; sleep 1; done
  return 1
}

cleanup() {
  # KEEP=1 leaves everything standing, processes included, so a failed run can
  # be poked at as it was.
  [ "${KEEP:-}" = 1 ] && return
  for p in "$DIR"/*.pid; do [ -f "$p" ] && kill "$(cat "$p")" 2> /dev/null || true; done
  sleep 1; dropdb --if-exists "$DB" 2> /dev/null || true; rm -rf "$DIR"
}
trap cleanup EXIT

api() { # api <keyfile> <METHOD> <path> [json]
  local k body; k=$(cat "$1"); body=${4-}; [ -z "$body" ] && body='{}'
  if [ "$2" = GET ]; then curl -s -H "Authorization: Bearer $k" "$GW$3"
  else curl -s -X "$2" -H "Authorization: Bearer $k" -H "Idempotency-Key: drill-$(uuidgen)" \
    -H 'Content-Type: application/json' --data-binary "$body" "$GW$3"; fi
}
# The holder's channel: a cookie jar and the session's own anti-CSRF token, as
# the platform's page would hold them. No tenant key is ever sent here.
holder() { # holder <jar> <METHOD> <path> [json]
  local jar=$1 method=$2 path=$3 body=${4-}
  [ -z "$body" ] && body='{}'
  local csrf=""; [ -f "$jar.csrf" ] && csrf=$(cat "$jar.csrf")
  if [ "$method" = GET ]; then curl -s -b "$jar" -c "$jar" "$GW$path"
  else curl -s -X "$method" -b "$jar" -c "$jar" -H "Idempotency-Key: holder-$(uuidgen)" \
    -H "X-UKYC-Holder-CSRF: $csrf" -H 'Content-Type: application/json' --data-binary "$body" "$GW$path"; fi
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
  # A port already in use is somebody else's agent — a drill left standing by
  # KEEP=1, most likely. Starting here would talk to it with this run's CA and
  # fail somewhere far away, so it is refused where it can still be explained.
  if bash -c "exec 3<>/dev/tcp/127.0.0.1/$port" 2> /dev/null; then
    echo "port $port is already in use: another drill's $name agent is still running" >&2
    exit 1
  fi
  ( AGENT_MODE=$mode AGENT_INSTITUTION_ID=$inst AGENT_KEYRING_NAME=$name AGENT_SECRETS_PATH=$keyring \
    AGENT_LISTEN=127.0.0.1:$port AGENT_TLS_CERT=$DIR/pki/agent-$name.pem AGENT_TLS_KEY=$DIR/pki/agent-$name.key \
    AGENT_CLIENT_CA=$DIR/pki/ca.pem AGENT_LOG_PATH=$keyring/signing-log.jsonl AGENT_RELOAD_INTERVAL=5s \
    nohup "$DIR/bin/signing-agent" > "$DIR/$name-agent.log" 2>&1 & echo $! > "$DIR/$name-agent.pid" )
  # Wait for the port rather than guessing: a cold binary takes longer than a
  # warm one, and everything after this talks to it.
  wait_for 30 bash -c "exec 3<>/dev/tcp/127.0.0.1/$port"
}
gateway() {
  [ -f "$DIR/gateway.pid" ] && { kill "$(cat "$DIR/gateway.pid")" 2> /dev/null || true; sleep 2; }
  ( env -i PATH="$PATH" HOME="$HOME" bash -c "set -a; . '$DIR/gateway.env'; set +a; exec '$DIR/bin/api-gateway-dev'" >> "$DIR/gateway.log" 2>&1 &
    echo $! > "$DIR/gateway.pid" )
  wait_for 30 curl -sf "$GW/healthz"
}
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
PB_PUB=$("$T" keyring platform --purpose presentation_binding --path "$DIR/trust" 2> /dev/null | awk '/public key/{print $3}')
"$T" pki dev --out "$DIR/pki" --agents trust,bank-a,bank-b > /dev/null 2>&1
export "$("$T" root init --path "$DIR/root" 2> /dev/null | grep -oE 'TRUST_ROOT_PUBKEYS=.*')"
export AGENT_CA=$DIR/pki/ca.pem CORE_TLS_CERT=$DIR/pki/core.pem CORE_TLS_KEY=$DIR/pki/core.key
agent trust $TRUST_PORT
for c in registry_ops:$OPS_PUB trust_log:$TL_PUB presentation_binding:$PB_PUB; do
  purpose=${c%%:*}; pub=${c#*:}
  "$T" root certify --registry $REGISTRY --purpose "$purpose" --key-id "platform/$purpose/v1" --public-key "$pub" \
    --not-before-seq 1 --valid-days 30 --path "$DIR/root" --out "$DIR/cert-$purpose.json" > /dev/null
  "$T" registry certify --registry $REGISTRY --in "$DIR/cert-$purpose.json" --path "$DIR/core" \
    --agent-url https://127.0.0.1:$TRUST_PORT > /dev/null
done
check "the root certifies the trust agent's three platform keys" test \
  "$(grep -c registry-entry "$DIR/trust/signing-log.jsonl")" -ge 3
{ echo "ENV=dev"; echo "PORT=$GW_PORT"; echo "POSTGRES_DSN=$POSTGRES_DSN"; echo "VALKEY_ADDR=${VALKEY_ADDR:-localhost:6379}"
  echo "LOG_LEVEL=info"; echo "SECRETS_PATH=$DIR/core"; echo "BLOB_PATH=$DIR/blobs"; echo "POLICY_PATH=$DIR/policies"
  echo "TRUST_REGISTRY_ID=$REGISTRY"; echo "TRUST_ROOT_PUBKEYS=$TRUST_ROOT_PUBKEYS"; echo "TRUST_AGENT_URL=https://127.0.0.1:$TRUST_PORT"
  echo "AGENT_CA=$AGENT_CA"; echo "CORE_TLS_CERT=$CORE_TLS_CERT"; echo "CORE_TLS_KEY=$CORE_TLS_KEY"
  echo "JOB_INTERVAL=2s"; } > "$DIR/gateway.env"
chmod 600 "$DIR/gateway.env"
gateway
check "the gateway serves the platform" curl -sf "$GW/healthz"
mint --platform governance drill-governance "$DIR/keys/gov.key"

echo "== Bank A (issuer) and Bank B (relier)"
register() { # register <bank> <port> <key purposes to register>
  local b=$1 port=$2 purposes=$3 admin_pub reg nonce sig
  "$T" agent keygen --name "$b" --path "$DIR/$b" --purposes "institution_admin${purposes:+,$purposes}" > "$DIR/$b-keygen.txt"
  admin_pub=$(awk '/institution_admin/{getline; print $2}' "$DIR/$b-keygen.txt")
  reg=$(gov POST /api/v1/admin/institutions "$(jq -nc --arg b "$b" --arg pub "$admin_pub" \
    '{legal_entity_ref:("LEI-CHANGE-"+$b), display_name:("Drill "+$b), environment:"dev", admin_key_id:($b+".institution_admin.v1"),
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
mint "$(tenant bank-b)" relier,onboarding,issuer_admin drill-bank-b "$DIR/keys/bank-b.key"
mint "$(tenant bank-a)" onboarding drill-bank-a-onboarding "$DIR/keys/bank-a-onboarding.key"
# A key of Bank A's that may read reliance links, so what refuses it below is
# ownership rather than its capabilities.
mint "$(tenant bank-a)" relier,onboarding drill-bank-a-relier "$DIR/keys/bank-a-relier.key"

# Bank A's policy issues credentials bound to a holder reference; Bank B's says
# what it accepts when it relies on one.
# Bank A's policy must be able to do two things the example policy does not: a
# CDD refresh (which is how a change re-verifies) and a change of the claim a
# stand-in document actually carries. Both are written in here rather than into
# the fixture, because the fixture is the example of a policy and this is the
# example of a bank that records changes.
#
# The insertion point is the end of the onboarding block — the next key at the
# left margin — rather than any particular comment, so adding a section to the
# fixture does not silently produce an invalid policy here.
sed "s/0192f000-0000-7000-8000-00000000a001/$(inst_id bank-a)/" "$svc/internal/domain/policy/testdata/policy-dev.yaml" |
  sed 's/require_holder_binding: false/require_holder_binding: true/' |
  sed 's/    - { type: NAME_CHANGE, claims: \[legal_name, date_of_birth\] }/    - { type: NAME_CHANGE, claims: [legal_name, date_of_birth, subject_token, primary_ovd, ovd_references] }/' |
  awk '/^onboarding:$/ { inside = 1 }
       /^[a-z_]+:/ && !/^onboarding:$/ && inside { print "  cdd_refresh: *context"; inside = 0 }
       { sub(/^  initial:$/, "  initial: \\&context"); print }
       END { if (inside) print "  cdd_refresh: *context" }' > "$DIR/policies/bank-a.yaml"
sed "s/0192f000-0000-7000-8000-00000000a001/$(inst_id bank-b)/" "$svc/internal/domain/policy/testdata/policy-dev.yaml" \
  > "$DIR/policies/bank-b.yaml"
"$T" keyring init --institution "$(inst_id bank-a)" --path "$DIR/core" > /dev/null 2>&1
"$T" keyring init --institution "$(inst_id bank-b)" --path "$DIR/core" > /dev/null 2>&1
echo "INSTITUTION_AGENTS=$(inst_id bank-a)=bank-a@https://127.0.0.1:$A_PORT" >> "$DIR/gateway.env"
gateway
check "the gateway restarts reaching Bank A's agent and both policies" curl -sf "$GW/healthz"

echo "== Bank A onboards a customer who consents to reuse, and issues"
session_is() { [ "$(api "$DIR/keys/bank-a-onboarding.key" GET "/api/v1/verification-sessions/$1" | jq -r "$2")" = "$3" ]; }
onboard() { # onboard <fixture>: prints the VERIFIED session's id
  local s k="$DIR/keys/bank-a-onboarding.key"
  s=$(api "$k" POST /api/v1/verification-sessions '{"subtype":"INITIAL"}' | jq -r .session_id)
  api "$k" POST "/api/v1/verification-sessions/$s/consents" \
    '{"consent_type":"SOURCE_DOCUMENT_FETCH","text_version":"fetch-v1","valid_until":"2099-01-01T00:00:00Z"}' > /dev/null
  api "$k" POST "/api/v1/verification-sessions/$s/consents" \
    '{"consent_type":"BIOMETRIC_REUSE_ENROLLMENT","text_version":"enrollment-v1","valid_until":"2099-01-01T00:00:00Z"}' > /dev/null
  api "$k" POST "/api/v1/verification-sessions/$s/ovd-sources" \
    "$(jq -nc --arg f "$1" '{subject_ref:$f, document_type:"DRIVING_LICENCE"}')" > /dev/null
  wait_for 60 session_is "$s" .waiting_for CAPTURE
  api "$k" POST "/api/v1/verification-sessions/$s/captures" \
    "$(jq -nc --arg c "$1:capture:$(uuidgen | tr '[:upper:]' '[:lower:]')" '{capture_ref:$c}')" > /dev/null
  wait_for 60 session_is "$s" .state VERIFIED
  echo "$s"
}
job_done() { [ "$(api "$DIR/keys/bank-a.key" GET "/api/v1/issuance-jobs/$1" | jq -r .state)" = COMPLETED ]; }
issue() { # issue <session>: prints the credential id
  local job cred
  job=$(api "$DIR/keys/bank-a.key" POST "/api/v1/verification-sessions/$1/issuance-jobs" | jq -r .issuance_job_id)
  wait_for 90 job_done "$job"
  cred=$(api "$DIR/keys/bank-a.key" GET "/api/v1/issuance-jobs/$job" | jq -r .credential_id)
  api "$DIR/keys/bank-a.key" GET "/api/v1/credentials/$cred" > "$DIR/credential-$cred.json"
  echo "$cred"
}
S1=$(onboard fx-pass-001)
C1=$(issue "$S1")
credential_field() { # credential_field <credential id> <jq path into the signed payload>
  local b64; b64=$(jq -r '.envelope.signed_bytes' "$DIR/credential-$1.json" | tr '_-' '/+')
  while [ $(( ${#b64} % 4 )) -ne 0 ]; do b64="$b64="; done
  printf '%s' "$b64" | openssl base64 -d -A | jq -r "$2"
}
check "the credential is issued, bound to the holder's reference" test \
  "$(credential_field "$C1" '.payload.holder_binding.method')" = ISSUER_ENROLLED_FACE_1TO1

echo "== Bank B asks for claims, and is told nothing it should not be"
transfer_of() { api "$DIR/keys/bank-b.key" GET "/api/v1/credential-transfer-sessions/$1"; }
XFER=$(api "$DIR/keys/bank-b.key" POST /api/v1/credential-transfer-sessions \
  "$(jq -nc --arg n "$(openssl rand -base64 16 | tr '+/' '-_' | tr -d '=')" \
     '{purpose_code:"ACCOUNT_OPENING", requested_claims:["subject_token"], min_assurance:"AL1", rp_nonce:$n}')")
XID=$(jq -r .presentation_id <<< "$XFER"); CODE=$(jq -r .request_code.human <<< "$XFER")
check "Bank B has a request code and no holder identifier" test -n "$CODE"
check "... and sees only that it is in progress" test "$(transfer_of "$XID" | jq -r '.status + " " + (.issuer_institution_id // "none")')" = \
  "IN_PROGRESS none"

echo "== the holder, on the platform's own channel"
JAR="$DIR/holder.jar"
open_session() { # open_session <jar> <code>
  local out; out=$(curl -s -c "$1" -H "Idempotency-Key: holder-$(uuidgen)" -H 'Content-Type: application/json' \
    --data-binary "$(jq -nc --arg c "$2" '{request_code:$c}')" "$GW/api/v1/holder/sessions")
  jq -r .csrf_token <<< "$out" > "$1.csrf"; echo "$out"
}
OPENED=$(open_session "$JAR" "$CODE")
check "the holder sees who is asking, by the registry's name for them" test "$(jq -r .recipient_name <<< "$OPENED")" = "Drill bank-b"
SHARE=$(api "$DIR/keys/bank-a.key" POST "/api/v1/credentials/$C1/share-codes" | jq -r .share_code.qr)
SELECTED=$(holder "$JAR" POST /api/v1/holder/sessions/current/credential-selection "$(jq -nc --arg c "$SHARE" '{share_code:$c}')")
check "the holder chooses their credential with Bank A's code" test "$(jq -r .state <<< "$SELECTED")" = CREDENTIAL_SELECTED
holder_state() { holder "$1" GET /api/v1/holder/sessions/current | jq -r .state; }
holder_reaches() { [ "$(holder_state "$1")" = "$2" ]; }
relier_reaches() { [ "$(transfer_of "$1" | jq -r .status)" = "$2" ]; }
check "the platform validates the credential on its own timers" wait_for 120 holder_reaches "$JAR" CREDENTIAL_VALIDATED
check "Bank B still sees only that it is in progress" test "$(transfer_of "$XID" | jq -r .status)" = IN_PROGRESS

CONSENT=$(holder "$JAR" GET /api/v1/holder/sessions/current/consent)
check "the consent text is the platform's own, naming both banks" bash -c \
  "jq -r .text <<< '$CONSENT' | grep -q 'Drill bank-b asks to receive information about you that Drill bank-a has already verified'"
check "the holder is offered a standing permission, as its own question" bash -c \
  "jq -e '.standing.text | test(\"If what Drill bank-a has verified about you changes\")' <<< '$CONSENT' > /dev/null"
check "... which says it stands, and when it ends" bash -c \
  "jq -e '.standing.text | test(\"this is a permission that stands\")' <<< '$CONSENT' > /dev/null &&
   jq -e '.standing.valid_until != null' <<< '$CONSENT' > /dev/null"
CONFIRMED=$(holder "$JAR" POST /api/v1/holder/sessions/current/consent \
  "$(jq -nc --arg d "$(jq -r .rendered_text_digest <<< "$CONSENT")" --arg s "$(jq -r .standing.rendered_text_digest <<< "$CONSENT")" \
     '{decision:"CAPTURE", rendered_text_digest:$d, allow_updates:true, standing_rendered_text_digest:$s}')")
check "the holder confirms the text they were shown, and allows updates" test "$(jq -r .state <<< "$CONFIRMED")" = CONSENT_CAPTURED
check "... and both permissions are on their own record" db_is \
  "SELECT string_agg(consent_type || ':' || state, ',' ORDER BY consent_type) FROM consents WHERE transfer_session_id = '$XID'" \
  "TRANSFER_DISCLOSURE:CAPTURED,UPDATE_DELIVERY:CAPTURED"

capture_as() { # capture_as <jar> <fixture>
  local ch ref digest
  ch=$(holder "$1" POST /api/v1/holder/sessions/current/challenges)
  ref="$2:capture:$(uuidgen | tr '[:upper:]' '[:lower:]')"
  digest=$(printf '%s' "$ref" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')
  holder "$1" POST /api/v1/holder/sessions/current/captures "$(jq -nc --arg c "$(jq -r .challenge_id <<< "$ch")" \
    --arg n "$(jq -r .server_nonce <<< "$ch")" --arg v "$(jq -r .visual_code <<< "$ch")" --arg r "$ref" --arg d "$digest" \
    '{challenge_id:$c, server_nonce:$n, visual_code:$v, capture_ref:$r, capture_digest:$d, duration_ms:5000}')"
}
VERIFIED=$(capture_as "$JAR" fx-pass-001)
check "one capture proves a live person and that they are the holder" test "$(jq -r .state <<< "$VERIFIED")" = HOLDER_VERIFIED
check "only now does Bank B learn who verified its customer" test \
  "$(transfer_of "$XID" | jq -r '.status + " " + .issuer_institution_id')" = "HOLDER_VERIFIED $(inst_id bank-a)"

echo "== the platform decides, authorizes and delivers on its own timers"
check "Bank B sees AUTHORIZED, with no one having asked the platform to" wait_for 120 relier_reaches "$XID" AUTHORIZED
# The platform makes the delivery available on its own timer, a moment after
# it authorizes; a relier retries, as one would.
retrieve() { # retrieve <transfer id> <file>
  api "$DIR/keys/bank-b.key" POST "/api/v1/credential-transfer-sessions/$1/delivery:retrieve" > "$2"
  jq -e '.claims' "$2" > /dev/null 2>&1
}
wait_for 60 retrieve "$XID" "$DIR/delivery.json"
DELIVERY=$(cat "$DIR/delivery.json")
check "Bank B retrieves the claim it asked for" test "$(jq -r '.claims[0].name' <<< "$DELIVERY")" = subject_token
# What Bank B does with what it received: the issuer's signature and receipt
# against the registry, the presentation receipt under a certified key and for
# itself, and every claim against Bank A's own commitment.
verify_delivery() {
  UKYC_API_KEY=$(cat "$DIR/keys/bank-b.key") "$T" delivery verify --gateway "$GW" --registry $REGISTRY \
    --in "$DIR/delivery.json" --audience "$(inst_id bank-b)" --env dev
}
VERDICT=$(verify_delivery)
check "Bank B verifies the issuer's signature and receipt for itself" test "$(jq -r .verdict <<< "$VERDICT")" = VALID
check "... the claim opens Bank A's own signed commitment" test "$(jq -r '.claims_verdict + " " + (.claims_opened|tostring)' <<< "$VERDICT")" = "VALID 1"
check "... and the presentation receipt is valid, for Bank B, for this presentation" test \
  "$(jq -r .receipt_verdict <<< "$VERDICT")" = VALID
check "the receipt names Bank B and nobody else" test \
  "$(jq -r '.presentation_receipt.signed.payload.audience_institution_id' <<< "$DELIVERY")" = "$(inst_id bank-b)"
check "... signed by the platform's presentation_binding key" test \
  "$(jq -r '.presentation_receipt.signed.hdr.key_id' <<< "$DELIVERY")" = "platform/presentation_binding/v1"
check "the holder check is a result, with no score or distance" bash -c \
  "jq -e '.holder_verification.liveness == \"PASS\" and .holder_verification.holder_match == \"PASS\"' <<< '$DELIVERY' > /dev/null &&
   ! jq -e '.. | objects | has(\"score\") or has(\"distance\")' <<< '$DELIVERY' > /dev/null 2>&1"
check "a second retrieval returns the same claims from Bank B's own custody" test \
  "$(api "$DIR/keys/bank-b.key" POST "/api/v1/credential-transfer-sessions/$XID/delivery:retrieve" | jq -r '.claims[0].value')" = \
  "$(jq -r '.claims[0].value' <<< "$DELIVERY")"
check "Bank B reads the consent it was given" test \
  "$(api "$DIR/keys/bank-b.key" GET "/api/v1/consents/$(jq -r '.presentation_receipt.signed.payload.consent_id' <<< "$DELIVERY")" \
    | jq -r '.consent_type + " " + .state')" = "TRANSFER_DISCLOSURE CONSUMED"
check "Bank A is told nothing of where its credential went" test \
  "$(psql -q -d "$DB" -At -c "SELECT count(*) FROM audit_records WHERE tenant_id = '$(tenant bank-a)' AND target_id = '$XID'")" = 0


echo "== Bank B onboards its customer on what it received"
b() { api "$DIR/keys/bank-b.key" "$@"; }
REUSE=$(b POST /api/v1/verification-sessions \
  "$(jq -nc --arg t "$XID" '{subtype:"CLAIMS", transfer_session_id:$t}')")
RID=$(jq -r .session_id <<< "$REUSE"); RBLOCK=$(jq -r .block_id <<< "$REUSE")
check "Bank B opens a reuse session on the delivery it collected" test \
  "$(jq -r '.session_type + " " + .subtype' <<< "$REUSE")" = "ONBOARDING_REUSE CLAIMS"
reuse_is() { [ "$(b GET "/api/v1/verification-sessions/$1" | jq -r "$2")" = "$3" ]; }
check "the platform's own intake verifies the delivery and Bank B decides" wait_for 120 reuse_is "$RID" .state VERIFIED
check "... VERIFIED, on its own policy" test "$(b GET "/api/v1/verification-sessions/$RID" | jq -r .decision.outcome)" = VERIFIED
check "a second session on the same delivery is refused" test \
  "$(b POST /api/v1/verification-sessions "$(jq -nc --arg t "$XID" '{subtype:"CLAIMS", transfer_session_id:$t}')" \
     | jq -r '.details.reason_code')" = DELIVERY_ALREADY_ONBOARDED
check "Bank B now holds an ACTIVE block it never verified itself" bash -c \
  "[ \"\$(psql -q -d '$DB' -At -c \"SELECT state || ' ' || origin FROM identity_blocks WHERE block_id = '$RBLOCK'\")\" = 'ACTIVE ONBOARDING_REUSE' ]"

echo "== the reliance that resulted is Bank B's own"
LINKS=$(b GET "/api/v1/reliance-links?block_id=$RBLOCK")
LINK=$(jq -r '.links[0].link_id' <<< "$LINKS")
check "Bank B sees one link, ACTIVE, naming Bank A" test \
  "$(jq -r '.links[0] | .state + " " + .link_type + " " + .issuer_institution_id' <<< "$LINKS")" = \
  "ACTIVE CREDENTIAL_RELIANCE $(inst_id bank-a)"
DETAIL=$(b GET "/api/v1/reliance-links/$LINK")
check "... with the presentation it rests on" test "$(jq -r '.basis | length' <<< "$DETAIL")" = 1
check "... and nothing of Bank A's own records in it" bash -c \
  "! grep -q '$(jq -r '.presentation_receipt.signed.payload.credential_digest' <<< "$DELIVERY")' <<< '$DETAIL'"
check "Bank A cannot read Bank B's link" test \
  "$(api "$DIR/keys/bank-a-relier.key" GET "/api/v1/reliance-links/$LINK" | jq -r .code)" = NOT_FOUND
check "... nor list links for a block it does not hold" test \
  "$(api "$DIR/keys/bank-a-relier.key" GET "/api/v1/reliance-links?block_id=$RBLOCK" | jq -r '.links | length')" = 0
check "Bank A holds no link rows at all" db_is \
  "SELECT count(*) FROM reliance_links WHERE tenant_id = '$(tenant bank-a)'" 0
check "the lineage reference is opaque, and not the credential's id" db_is \
  "SELECT count(*) FROM reliance_links WHERE link_id = '$LINK' AND encode(issuer_lineage_ref,'hex') LIKE '%$(echo "$C1" | tr -d - | cut -c1-8)%'" 0
check "the router's own mapping is the platform's, and active" db_is \
  "SELECT active::text FROM reliance_routes WHERE link_id = '$LINK'" true

echo "== the holder sees who received their credential"
HISTORY=$(holder "$JAR" GET /api/v1/holder/sessions/current/consents)
check "the holder's own consent history names Bank B by name" test \
  "$(jq -r '[.consents[] | select(.type == "TRANSFER_DISCLOSURE")][0].recipient' <<< "$HISTORY")" = "Drill bank-b"
check "... the link it produced" bash -c \
  "[ -n '$LINK' ] && [ \"$(jq -r '[.consents[] | select(.type == "TRANSFER_DISCLOSURE")][0].link_id' <<< "$HISTORY")\" = '$LINK' ]"
check "... and the standing permission they granted, as its own entry" test \
  "$(jq -r '[.consents[] | select(.type == "UPDATE_DELIVERY")][0].state' <<< "$HISTORY")" = GRANTED



echo "== the customer's details change at Bank A"
a() { api "$DIR/keys/bank-a-onboarding.key" "$@"; }
BLOCK=$(a GET "/api/v1/verification-sessions/$S1" | jq -r .block_id)
CHANGE=$(a POST "/api/v1/identity-blocks/$BLOCK/changes" \
  '{"source":"CUSTOMER_REQUEST","change_type":"NAME_CHANGE","claims":["subject_token"]}')
CID=$(jq -r .change_id <<< "$CHANGE")
check "Bank A records the change on its own customer" test "$(jq -r .state <<< "$CHANGE")" = REVERIFICATION_PENDING
check "... which opened a CDD refresh of its own" test \
  "$(a GET "/api/v1/verification-sessions/$(jq -r .session_id <<< "$CHANGE")" | jq -r '.session_type + " " + .subtype')" = \
  "ONBOARDING_FULL CDD_REFRESH"
check "a second change on the same block is refused while one is open" test \
  "$(a POST "/api/v1/identity-blocks/$BLOCK/changes" \
     '{"source":"CUSTOMER_REQUEST","change_type":"ADDRESS_CHANGE","claims":["address"]}' | jq -r .details.reason_code)" = \
  CHANGE_IN_PROGRESS

# The re-verification is an ordinary refresh: the customer's documents again,
# and this time they are a different person on paper.
RS=$(jq -r .session_id <<< "$CHANGE")
a POST "/api/v1/verification-sessions/$RS/consents" \
  '{"consent_type":"SOURCE_DOCUMENT_FETCH","text_version":"fetch-v1","valid_until":"2099-01-01T00:00:00Z"}' > /dev/null
# A different person on paper: another of the stand-in's fixtures, which is
# what "the subject changed" looks like with documents that carry no names.
a POST "/api/v1/verification-sessions/$RS/ovd-sources" '{"subject_ref":"fx-duplicate-009","document_type":"DRIVING_LICENCE"}' > /dev/null
check "the change's own refresh asks for a capture" wait_for 60 session_is "$RS" .waiting_for CAPTURE
a POST "/api/v1/verification-sessions/$RS/captures" \
  "$(jq -nc --arg c "fx-duplicate-009:capture:$(uuidgen | tr '[:upper:]' '[:lower:]')" '{capture_ref:$c}')" > /dev/null
check "the re-verification verifies on the platform's own timers" wait_for 120 session_is "$RS" .state VERIFIED

change_is() { [ "$(a GET "/api/v1/identity-blocks/$BLOCK/changes/$CID" | jq -r "$2")" = "$3" ]; }
check "the block takes a new version, and the change records what changed" wait_for 120 change_is x .block_version_no 2
check "... a material change: who the customer is has changed" wait_for 60 change_is x .material_change true
check "... and the predecessor is revoked at once, before any successor exists" wait_for 60 db_is \
  "SELECT state FROM credentials WHERE credential_id = '$C1'" REVOKED
check "version 1 still says exactly what it said" db_is \
  "SELECT (claim_names IS NOT NULL AND material_change = false)::text FROM identity_block_versions
    WHERE block_id = '$BLOCK' AND version_no = 1" true

echo "== the successor is issued, and the hand-off is made"
check "the change reaches its end: a successor issued" wait_for 300 change_is x .state NEW_CREDENTIAL_ISSUED
C2=$(psql -q -d "$DB" -At -c "SELECT credential_id FROM credentials WHERE supersedes = '$C1'")
check "the successor names its predecessor and takes the lineage's next place" db_is \
  "SELECT (supersedes = '$C1')::text || ' ' || lineage_seq FROM credentials WHERE credential_id = '$C2'" "true 2"
check "... in the same lineage, and nothing of C1's own bytes changed" db_is \
  "SELECT (a.lineage_id = b.lineage_id)::text FROM credentials a, credentials b
    WHERE a.credential_id = '$C1' AND b.credential_id = '$C2'" true
check "the hand-off carries the lineage and the claim names, and no value" bash -c \
  "[ \"\$(psql -q -d '$DB' -At -c \"SELECT (payload->>'lineage_id' IS NOT NULL)::text || ' ' ||
      (payload->>'from_lineage_seq') || ' ' || (payload->>'to_lineage_seq')
      FROM domain_events WHERE event_type = 'KYCIdentityChanged' AND aggregate_id = '$CID'\")\" = 'true 1 2' ]"

echo "== the platform tells the institution that relied on it, and Bank A learns nothing"
inbox() { b GET '/api/v1/change-notifications?unanswered=true'; }
has_change_notice() { [ "$(inbox | jq -r '[.notifications[] | select(.class == "REISSUED")] | length')" = 1 ]; }
check "Bank B's inbox holds the news, on the platform's own timers" wait_for 120 has_change_notice
NOTICE=$(inbox | jq -c '[.notifications[] | select(.class == "REISSUED")][0]')
NID=$(jq -r .notification_id <<< "$NOTICE")
check "... about its own link, from position 1 to position 2" test \
  "$(jq -r '.link_id + " " + (.from_lineage_seq|tostring) + " " + (.to_lineage_seq|tostring)' <<< "$NOTICE")" = \
  "$LINK 1 2"
check "... naming the claim that changed, in the scope Bank B was disclosed" test \
  "$(jq -r '.changed_claims_in_scope | join(",")' <<< "$NOTICE")" = subject_token
check "... with a successor to collect, and the predecessor's standing" test \
  "$(jq -r '(.successor_retrievable|tostring) + " " + .predecessor_status' <<< "$NOTICE")" = "true REVOKED"
check "... and nothing of Bank A's own records: not the lineage, not the credential" bash -c \
  "! grep -q '$C2' <<< '$NOTICE' && ! grep -qi \"\$(psql -q -d '$DB' -At -c \"SELECT lineage_id FROM credentials WHERE credential_id = '$C2'\")\" <<< '$NOTICE'"
check "Bank A holds no propagation, no dependent and no notification" db_is \
  "SELECT (SELECT count(*) FROM change_propagations WHERE tenant_id = '$(tenant bank-a)')
        + (SELECT count(*) FROM change_notifications WHERE tenant_id = '$(tenant bank-a)' OR relier_tenant_id = '$(tenant bank-a)')
        + (SELECT count(*) FROM propagation_dependents WHERE relier_tenant_id = '$(tenant bank-a)')" 0
check "... and no event or audit record of Bank A's names Bank B" db_is \
  "SELECT (SELECT count(*) FROM domain_events WHERE tenant_id = '$(tenant bank-a)' AND payload::text LIKE '%$(tenant bank-b)%')
        + (SELECT count(*) FROM audit_records WHERE tenant_id = '$(tenant bank-a)' AND (target_id = '$LINK' OR actor_id = '$LINK'))" 0
check "the change Bank A can read ends at the hand-off and counts nobody" bash -c \
  "! a GET '/api/v1/identity-blocks/$BLOCK/changes/$CID' | grep -qE 'dependent|notification|relier'"

echo "== Bank B reads it, collects the successor, and checks it for itself"
READ=$(b GET "/api/v1/change-notifications/$NID")
check "the first read is what records the delivery" test "$(jq -r .state <<< "$READ")" = DELIVERED
# The platform will not release what it cannot currently vouch for: the
# successor's status list is published on its own timer, and until it is the
# answer is "not just now". A relier retries, as one would.
collect() {
  b POST "/api/v1/change-notifications/$NID/retrieve" > "$DIR/update.json"
  jq -e '.claims' "$DIR/update.json" > /dev/null 2>&1
}
check "Bank B collects the successor under its customer's standing permission" wait_for 120 collect
check "... at the lineage's next place" test "$(jq -r '.lineage_seq' "$DIR/update.json")" = 2
check "... with the claim it was allowed, and its salt" test \
  "$(jq -r '.claims[0].name + " " + ((.claims[0].salt | length) > 0 | tostring)' "$DIR/update.json")" = "subject_token true"
check "... and no presentation receipt, because there was no presentation" bash -c \
  "! jq -e '.presentation_receipt' '$DIR/update.json' > /dev/null 2>&1"
VERDICT=$(UKYC_API_KEY=$(cat "$DIR/keys/bank-b.key") "$T" update verify --gateway "$GW" --registry $REGISTRY \
  --in "$DIR/update.json" --holds "$C1" --at 1 --env dev)
check "Bank B verifies Bank A's signature and receipt for itself" test "$(jq -r .verdict <<< "$VERDICT")" = VALID
check "... that it continues the lineage it relied on" test "$(jq -r .continuity_verdict <<< "$VERDICT")" = VALID
check "... and that the claim opens Bank A's own commitment" test \
  "$(jq -r '.claims_verdict + " " + (.claims_opened|tostring)' <<< "$VERDICT")" = "VALID 1"
BAD=$(UKYC_API_KEY=$(cat "$DIR/keys/bank-b.key") "$T" update verify --gateway "$GW" --registry $REGISTRY \
  --in "$DIR/update.json" --holds "$C2" --at 2 --env dev)
check "a successor that does not continue what it holds is refused by its own check" test \
  "$(jq -r .continuity_verdict <<< "$BAD")" = INVALID
check "a second collection returns what it was given, from its own custody" test \
  "$(b POST "/api/v1/change-notifications/$NID/retrieve" | jq -r '.claims[0].value')" = \
  "$(jq -r '.claims[0].value' "$DIR/update.json")"

echo "== Bank B says what it did, and the record follows"
ACK=$(b POST "/api/v1/change-notifications/$NID/acknowledge" '{"outcome":"APPLIED","lineage_seq":2}')
check "Bank B acknowledges, with the position it now stands on" test \
  "$(jq -r '.state + " " + .outcome' <<< "$ACK")" = "ACKNOWLEDGED APPLIED"
check "... and its dependent state says so" db_is \
  "SELECT applied_lineage_seq::text FROM dependent_states WHERE link_id = '$LINK'" 2
check "the propagation is complete, every dependent having answered" wait_for 60 db_is \
  "SELECT state FROM change_propagations WHERE lineage_id = (SELECT lineage_id FROM credentials WHERE credential_id = '$C2')
     AND class = 'REISSUED'" PROPAGATION_COMPLETED
check "answering again changes nothing" test \
  "$(b POST "/api/v1/change-notifications/$NID/acknowledge" '{"outcome":"STOPPED_RELIANCE","lineage_seq":2}' | jq -r .outcome)" = APPLIED
check "nothing is left in Bank B's inbox to act on" test "$(inbox | jq -r '.notifications | length')" = 0

echo "== a relier that never answers"
# The customer changes again; this time Bank B says nothing, and the window
# closes on its own.
C3_BEFORE=$C2
CHANGE2=$(a POST "/api/v1/identity-blocks/$BLOCK/changes" \
  '{"source":"CUSTOMER_REQUEST","change_type":"NAME_CHANGE","claims":["subject_token"]}')
CID2=$(jq -r .change_id <<< "$CHANGE2"); RS2=$(jq -r .session_id <<< "$CHANGE2")
a POST "/api/v1/verification-sessions/$RS2/consents" \
  '{"consent_type":"SOURCE_DOCUMENT_FETCH","text_version":"fetch-v1","valid_until":"2099-01-01T00:00:00Z"}' > /dev/null
# And back again: a second change, with the customer as they were first known.
a POST "/api/v1/verification-sessions/$RS2/ovd-sources" '{"subject_ref":"fx-pass-001","document_type":"DRIVING_LICENCE"}' > /dev/null
check "the second change's refresh asks for a capture" wait_for 60 session_is "$RS2" .waiting_for CAPTURE
a POST "/api/v1/verification-sessions/$RS2/captures" \
  "$(jq -nc --arg c "fx-pass-001:capture:$(uuidgen | tr '[:upper:]' '[:lower:]')" '{capture_ref:$c}')" > /dev/null
# A function, not `bash -c`: the drill's own helpers do not exist in a fresh
# shell, so a check written that way could never pass.
change2_is() { [ "$(a GET "/api/v1/identity-blocks/$BLOCK/changes/$CID2" | jq -r "$1")" = "$2" ]; }
check "the second change runs to its own hand-off" wait_for 300 change2_is .state NEW_CREDENTIAL_ISSUED
has_second_notice() { [ "$(inbox | jq -r '[.notifications[] | select(.class == "REISSUED")] | length')" = 1 ]; }
check "Bank B is told again" wait_for 120 has_second_notice
NID2=$(inbox | jq -r '[.notifications[] | select(.class == "REISSUED")][0].notification_id')

# The window is a week; the drill does not wait for it.
psql -q -d "$DB" -c "UPDATE change_notifications SET ack_due_at = now() - interval '1 minute' WHERE notification_id = '$NID2'" > /dev/null
check "the window closes on the platform's own timer" wait_for 120 db_is \
  "SELECT state FROM change_notifications WHERE notification_id = '$NID2'" EXPIRED
check "... and the propagation times out, with nobody having answered" wait_for 60 db_is \
  "SELECT state FROM change_propagations WHERE propagation_id =
     (SELECT propagation_id FROM change_notifications WHERE notification_id = '$NID2')" ACKNOWLEDGEMENT_TIMEOUT
check "Bank B can still read what it was told" test \
  "$(b GET "/api/v1/change-notifications/$NID2" | jq -r .state)" = EXPIRED
LATE=$(b POST "/api/v1/change-notifications/$NID2/acknowledge" '{"outcome":"APPLIED","lineage_seq":3}')
check "a late answer is still accepted" test "$(jq -r '.state + " " + .outcome' <<< "$LATE")" = "ACKNOWLEDGED APPLIED"
check "... and moves what Bank B stands on" db_is \
  "SELECT applied_lineage_seq::text FROM dependent_states WHERE link_id = '$LINK'" 3
# The first notice, answered again about position 2, when Bank B already stands
# on 3: its answer is kept and nothing moves.
check "answering an older notice again changes nothing" test \
  "$(b POST "/api/v1/change-notifications/$NID/acknowledge" '{"outcome":"APPLIED","lineage_seq":2}' | jq -r .outcome)" = APPLIED
check "... and what Bank B stands on is still the later position" db_is \
  "SELECT applied_lineage_seq::text FROM dependent_states WHERE link_id = '$LINK'" 3

echo "== without the holder's permission, nothing is delivered"
# The holder withdraws the standing permission; the next change is news Bank B
# must ask its customer about.
holder "$JAR" POST /api/v1/holder/sessions/current/consent:withdraw > /dev/null
check "the standing permission goes with the reliance the holder withdrew" wait_for 30 db_is \
  "SELECT state FROM consents WHERE transfer_session_id = '$XID' AND consent_type = 'UPDATE_DELIVERY'" REVOKED
check "a collection on it is refused, and says what the relier must do" test \
  "$(b POST "/api/v1/change-notifications/$NID2/retrieve" | jq -r .details.reason_code)" = CONSENT_WITHDRAWN

echo "== $pass passed, $fail failed"
[ "$fail" -eq 0 ]
