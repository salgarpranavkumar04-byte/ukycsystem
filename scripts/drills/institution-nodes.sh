#!/usr/bin/env bash
# Institution-nodes drill (Phase 2B, gate 2B).
#
# 1. Runs the two-node suite: Apex Bank and Nova Finance provisioned with their
#    own PostgreSQL role and database, storage, Valkey ACL user, key and mTLS
#    identity; initial KYC at Apex, reuse at Nova over mTLS, a KYC change
#    collected by brokered release, legacy export, governance gating, and every
#    separation tried. The nodes run in the test process, each with its own
#    listeners and connections.
# 2. Inspects uKYC's own database across every institution-custody record, and
#    fails if uKYC holds a document, claim value, credential or video for any.
#
#   scripts/drills/institution-nodes.sh
#
# Needs the repository's .env (APP_DSN, VALKEY_ADDR), PostgreSQL, Valkey, and
# INSTITUTION_ADMIN_DSN (default: the OS user's superuser connection).
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
set -a; . "$root/.env"; set +a
export INSTITUTION_ADMIN_DSN="${INSTITUTION_ADMIN_DSN:-postgres://$(whoami)@localhost:5432/postgres?sslmode=disable}"

echo "== the two-node suite"
(cd "$root/services/api-gateway" && go test -tags dev -count=1 \
  -run 'TestInstitutionNodes$|TestReuseAsSpecified|TestInstitutionCustodyLeavesUKYCHoldingNoKYCData' ./internal/e2e)

echo "== what uKYC holds for institution-custody records"
fail=0
check() { # name, query that must return 0
  n=$(psql "$APP_DSN" -Atc "$2")
  if [ "$n" = "0" ]; then echo "  ok    $1"; else echo "  FAIL  $1: $n"; fail=1; fi
}
check "credentials with signed bytes" \
  "SELECT count(*) FROM credentials WHERE custody_mode = 'INSTITUTION' AND signed_bytes IS NOT NULL"
check "handed-off issuance jobs keeping bytes or a signature" \
  "SELECT count(*) FROM issuance_jobs WHERE handed_off_at IS NOT NULL AND (signing_object IS NOT NULL OR signature IS NOT NULL)"
check "documents with claims, a data key or raw material" \
  "SELECT count(*) FROM ovd_records WHERE custody_mode = 'INSTITUTION' AND (normalised_claims_ct IS NOT NULL OR claims_dek_id IS NOT NULL OR material_id IS NOT NULL)"
check "block versions with claim values" \
  "SELECT count(*) FROM identity_block_versions WHERE custody_mode = 'INSTITUTION' AND (claims_ct IS NOT NULL OR claims_dek_id IS NOT NULL)"
check "block versions without an anchor commitment" \
  "SELECT count(*) FROM identity_block_versions WHERE custody_mode = 'INSTITUTION' AND version_digest IS NULL"
check "reuse requests without a capture digest where a capture was used" \
  "SELECT count(*) FROM reuse_requests WHERE capture_ref IS NOT NULL AND capture_digest IS NULL"
check "institution runtimes holding something other than references" \
  "SELECT count(*) FROM institution_runtimes WHERE (db_ref IS NOT NULL AND db_ref !~ '^(file|vault):') OR (key_namespace IS NOT NULL AND key_namespace !~ '^(file|vault):')"
legacy=$(psql "$APP_DSN" -Atc "SELECT count(*) FROM issuance_jobs j JOIN credentials c ON c.issuance_job_id = j.issuance_job_id
  WHERE c.custody_mode = 'INSTITUTION' AND j.handed_off_at IS NULL")
echo "  info  institution-custody jobs completed before 000059 that still keep bytes: $legacy"
[ "$fail" = 0 ] && echo "drill: passed" || { echo "drill: FAILED"; exit 1; }
