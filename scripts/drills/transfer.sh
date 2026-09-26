#!/usr/bin/env bash
# Transfer drill (Phase 1B, Sprint 1.6): the real binaries, as separate
# processes — a trust agent holding the registry_ops, trust_log and
# presentation_binding keys, Bank A's own signing agent, the gateway with its
# stand-in providers — driven over the HTTP API, with the gateway's own timers
# doing the platform's work.
#
# Bank A issues a credential bound to its customer. Bank B asks for claims and
# gets a code. The holder opens the platform's own channel with it, chooses
# their credential, reads the platform's consent text and confirms it, and
# proves they are the holder with one capture. Only then does Bank B learn who
# verified its customer, and retrieve the claims — which open Bank A's own
# signed commitments. Then: a presenter who is not the holder, a revocation
# between authorization and retrieval, and replays of a spent code and a used
# nonce.
#
#   scripts/drills/transfer.sh            # run, then clean up
#   KEEP=1 scripts/drills/transfer.sh     # leave the processes, database and directory
#
# Needs a local PostgreSQL where the current OS user may create databases,
# Valkey, jq, and the repository's .env for the roles' connection strings. It
# uses a throwaway database (DRILL_DB, default ukyc_drill_transfer) and
# directory (DRILL_DIR, default a new temp dir). API keys live in 0600 files
# under that directory and are never printed.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
svc="$root/services/api-gateway"
DB="${DRILL_DB:-ukyc_drill_transfer}"
DIR="${DRILL_DIR:-$(mktemp -d -t ukyc-transfer)}"
GW_PORT=18290 TRUST_PORT=18643 A_PORT=18644 B_PORT=18645
GW="http://localhost:$GW_PORT"
REGISTRY=drill-transfer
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
  ( AGENT_MODE=$mode AGENT_INSTITUTION_ID=$inst AGENT_KEYRING_NAME=$name AGENT_SECRETS_PATH=$keyring \
    AGENT_LISTEN=127.0.0.1:$port AGENT_TLS_CERT=$DIR/pki/agent-$name.pem AGENT_TLS_KEY=$DIR/pki/agent-$name.key \
    AGENT_CLIENT_CA=$DIR/pki/ca.pem AGENT_LOG_PATH=$keyring/signing-log.jsonl AGENT_RELOAD_INTERVAL=5s \
    nohup "$DIR/bin/signing-agent" > "$DIR/$name-agent.log" 2>&1 & echo $! > "$DIR/$name-agent.pid" )
  sleep 1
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
    '{legal_entity_ref:("LEI-XFER-"+$b), display_name:("Drill "+$b), environment:"dev", admin_key_id:($b+".institution_admin.v1"),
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

# Bank A's policy issues credentials bound to a holder reference; Bank B's says
# what it accepts when it relies on one.
sed "s/0192f000-0000-7000-8000-00000000a001/$(inst_id bank-a)/" "$svc/internal/domain/policy/testdata/policy-dev.yaml" |
  sed 's/require_holder_binding: false/require_holder_binding: true/' > "$DIR/policies/bank-a.yaml"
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
CONFIRMED=$(holder "$JAR" POST /api/v1/holder/sessions/current/consent \
  "$(jq -nc --arg d "$(jq -r .rendered_text_digest <<< "$CONSENT")" '{decision:"CAPTURE", rendered_text_digest:$d}')")
check "the holder confirms the text they were shown" test "$(jq -r .state <<< "$CONFIRMED")" = CONSENT_CAPTURED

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

echo "== a presenter who is not the holder"
XFER2=$(api "$DIR/keys/bank-b.key" POST /api/v1/credential-transfer-sessions \
  "$(jq -nc --arg n "$(openssl rand -base64 16 | tr '+/' '-_' | tr -d '=')" \
     '{purpose_code:"ACCOUNT_OPENING", requested_claims:["subject_token"], min_assurance:"AL1", rp_nonce:$n}')")
XID2=$(jq -r .presentation_id <<< "$XFER2")
JAR2="$DIR/holder2.jar"
open_session "$JAR2" "$(jq -r .request_code.human <<< "$XFER2")" > /dev/null
SHARE2=$(api "$DIR/keys/bank-a.key" POST "/api/v1/credentials/$C1/share-codes" | jq -r .share_code.qr)
holder "$JAR2" POST /api/v1/holder/sessions/current/credential-selection "$(jq -nc --arg c "$SHARE2" '{share_code:$c}')" > /dev/null
wait_for 120 holder_reaches "$JAR2" CREDENTIAL_VALIDATED
CONSENT2=$(holder "$JAR2" GET /api/v1/holder/sessions/current/consent)
holder "$JAR2" POST /api/v1/holder/sessions/current/consent \
  "$(jq -nc --arg d "$(jq -r .rendered_text_digest <<< "$CONSENT2")" '{decision:"CAPTURE", rendered_text_digest:$d}')" > /dev/null
MISMATCH=$(capture_as "$JAR2" fx-duplicate-009)
check "a live person who is not the holder is a mismatch" test "$(jq -r .state <<< "$MISMATCH")" = HOLDER_MISMATCH
check "Bank B is told its own channel did not pass, and nothing of the credential" test \
  "$(transfer_of "$XID2" | jq -r '.status + " " + .coarse_reason')" = "NOT_COMPLETED HOLDER_VERIFICATION_NOT_PASSED"

echo "== a revocation between authorization and retrieval"
XFER3=$(api "$DIR/keys/bank-b.key" POST /api/v1/credential-transfer-sessions \
  "$(jq -nc --arg n "$(openssl rand -base64 16 | tr '+/' '-_' | tr -d '=')" \
     '{purpose_code:"ACCOUNT_OPENING", requested_claims:["subject_token"], min_assurance:"AL1", rp_nonce:$n}')")
XID3=$(jq -r .presentation_id <<< "$XFER3")
JAR3="$DIR/holder3.jar"
open_session "$JAR3" "$(jq -r .request_code.human <<< "$XFER3")" > /dev/null
SHARE3=$(api "$DIR/keys/bank-a.key" POST "/api/v1/credentials/$C1/share-codes" | jq -r .share_code.qr)
holder "$JAR3" POST /api/v1/holder/sessions/current/credential-selection "$(jq -nc --arg c "$SHARE3" '{share_code:$c}')" > /dev/null
wait_for 120 holder_reaches "$JAR3" CREDENTIAL_VALIDATED
CONSENT3=$(holder "$JAR3" GET /api/v1/holder/sessions/current/consent)
holder "$JAR3" POST /api/v1/holder/sessions/current/consent \
  "$(jq -nc --arg d "$(jq -r .rendered_text_digest <<< "$CONSENT3")" '{decision:"CAPTURE", rendered_text_digest:$d}')" > /dev/null
capture_as "$JAR3" fx-pass-001 > /dev/null
wait_for 120 relier_reaches "$XID3" AUTHORIZED
api "$DIR/keys/bank-a.key" POST "/api/v1/credentials/$C1/revoke" '{"reason_code":"ISSUER_REVOKED"}' > /dev/null
db_is() { # db_is <sql> <expected>
  [ "$(psql -q -d "$DB" -At -c "$1")" = "$2" ]
}
check "Bank A's revocation stands" wait_for 30 db_is "SELECT state FROM credentials WHERE credential_id = '$C1'" REVOKED
# The platform's own sweep may have ended the delivery before Bank B asked, or
# the release check ends it as Bank B asks: either way nothing is handed over,
# and the reason says which.
api "$DIR/keys/bank-b.key" POST "/api/v1/credential-transfer-sessions/$XID3/delivery:retrieve" > "$DIR/refused.json"
refused_without_claims() {
  [ "$(jq -r '.claims // "none"' "$DIR/refused.json")" = none ] || return 1
  case "$(jq -r '.code' "$DIR/refused.json")" in
    # Either the release check refuses it, the platform's own sweep ended it
    # first, or the delivery was never created because the ground had already
    # moved (§30.14, AUTHORIZED → AUTHORIZATION_REVOKED).
    PRECONDITION_FAILED | NOT_FOUND) return 0 ;;
  esac
  return 1
}
check "the delivery is refused, and no claims are handed over" refused_without_claims
check "... and the transfer ends as AUTHORIZATION_REVOKED" wait_for 30 db_is \
  "SELECT state FROM credential_transfer_sessions WHERE transfer_session_id = '$XID3'" AUTHORIZATION_REVOKED

echo "== replays"
SPENT=$(curl -s -o /dev/null -w '%{http_code}' -H "Idempotency-Key: holder-$(uuidgen)" -H 'Content-Type: application/json' \
  --data-binary "$(jq -nc --arg c "$CODE" '{request_code:$c}')" "$GW/api/v1/holder/sessions")
check "a spent request code opens no second session" test "$SPENT" = 404
REUSED=$(openssl rand -base64 16 | tr '+/' '-_' | tr -d '=')
ask_with_nonce() { api "$DIR/keys/bank-b.key" POST /api/v1/credential-transfer-sessions \
  "$(jq -nc --arg n "$1" '{purpose_code:"ACCOUNT_OPENING", requested_claims:["subject_token"], min_assurance:"AL1", rp_nonce:$n}')"; }
ask_with_nonce "$REUSED" > /dev/null
check "a nonce Bank B has already used is refused" test \
  "$(ask_with_nonce "$REUSED" | jq -r '.details.reason_code')" = RP_NONCE_REUSED

echo "== $pass passed, $fail failed"
[ "$fail" -eq 0 ]
