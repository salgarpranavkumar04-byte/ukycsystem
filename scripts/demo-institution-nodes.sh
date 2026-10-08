#!/usr/bin/env bash
# Phase 2B demo: Apex Bank and Nova Finance as two independent institution
# nodes on one machine. Builds the binaries, then provisions both institutions
# (own PostgreSQL role and database, storage, Valkey ACL user, key, mTLS
# identity), starts their nodes, and runs:
#   Demo 1  initial KYC at Apex — Apex's data lands in Apex's database only
#   Demo 2  reuse at Nova — Apex's node releases to Nova over mTLS; Nova
#           verifies the government's and Apex's signatures and accepts
#   Demo 3  separation — cross-database connects, cache namespaces, keys,
#           storage and non-core mTLS clients are all refused
# Test databases, roles and cache users are dropped afterwards.
#
# Needs: .env (APP_DSN, VALKEY_ADDR), a running PostgreSQL and Valkey, and
# INSTITUTION_ADMIN_DSN (a role that may create roles and databases); locally
# it defaults to the OS user's superuser connection.
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
export INSTITUTION_ADMIN_DSN="${INSTITUTION_ADMIN_DSN:-postgres://$(whoami)@localhost:5432/postgres?sslmode=disable}"
cd services/api-gateway
echo "== building institution-node, institution-provisioner, api-gateway"
go build -o /dev/null ./cmd/institution-node ./cmd/institution-provisioner ./cmd/api-gateway
echo "== running the demo"
go test -tags dev -count=1 -v -run 'TestInstitutionNodes$' ./internal/e2e 2>&1 \
  | grep -vE 'TLS handshake error' | sed -E 's/^ +institutionnodes_test.go:[0-9]+: /   /'
