# Phase 2B — Institution Nodes and Cross-Institution Reuse: Implementation Report

_2026-10-09. Branch `feature/phase-2b-institution-custody`. This covers the request "Implement the target
institution-node architecture and corrected cross-institution reuse". The report follows that request's
§55 outline._

## 1. Existing architecture inspected

These were already in place when this work started (Phase 2B steps 1–9 and 11, commits `ad9a54e`…`a34dab6`):

- **Government-signature verifiability.** Government document keys are written to the trust registry through its
  existing `DOCUMENT_ISSUER_KEY_CHANGED` entry. Credential schema v2 commits to `SHA-256(signed_bytes)`.
- **Institution custody (`custody_mode`).** New records carry `INSTITUTION`. Legacy records stay `PLATFORM_LEGACY`.
- **Identity anchors and pairwise relationships.** The `anchor` package plus `anchor_relationships`.
- **Institution-driven reuse.** Covers the attestation, the exact document, fresh presence, the relier-side
  verifier, and acceptance.

The institution store was an in-process mock. Every institution's data lived in one Go map. There was no
separate database, process, key or network identity per institution.

## 2. Files changed

| File | Change |
|---|---|
| `internal/institution/{store.go,mock.go}` | `KindCapture`, `FetchCapture`; mock rewritten over the shared release code |
| `internal/domain/trust/institutions.go` | `WithInstitutionNodes`: Register creates the runtime row, and Approve requires a ready node |
| `internal/domain/institutionreuse/reuse.go` | Reads the relier's capture through the store and checks its digest; failure codes renamed; a refusal names no credential |
| `internal/verifier/{reuse.go,source.go}` | Failure codes aligned with the request's list (§16) |
| `internal/service/service.go` | `Settings.InstitutionNodes` turns on governance gating |
| `internal/gateway/gateway.go`, `internal/config/config.go` | `INSTITUTION_NODES_PKI` switches custody to the real nodes |
| `internal/devwiring/devwiring.go` | Stand-in reuse presence for either custody kind |
| `internal/testenv/testenv.go` | `Institutions` is now an `institution.Store`; adds `InstitutionMock` and `WithInstitutionNodes` |
| `internal/schemacheck/pii_columns_test.go` | Review entries for the new runtime columns |
| `docs/phase-2b/README.md`, `docs/phase-2b/reuse-architecture.md`, `docs/phase-status.md` | Updated to match what was built |

## 3. New files created

| Path | Purpose |
|---|---|
| `cmd/institution-node/main.go` | One binary, run once per institution |
| `cmd/institution-provisioner/main.go` | Provisioning sweep; `-migrate-legacy` |
| `internal/institutionnode/{node.go,server.go,serve.go}` | The node: encrypted object store, mTLS data plane, app API |
| `internal/institutionnode/migrations/000001_institution_node.*.sql` | The node's own schema |
| `internal/institution/release.go` | The release protocol, written once for the mock and the node |
| `internal/institutionclient/client.go` | uKYC's core reaching nodes over mTLS |
| `internal/provision/{provision.go,pki.go}` | Resumable provisioner and development PKI |
| `internal/domain/credential/migrate.go` | Legacy credential export, verify, import and grace |
| `internal/e2e/institutionnodes_test.go` | Two real nodes: the demo and the isolation tests |
| `scripts/demo-institution-nodes.sh` | Runs the demo |

## 4. New database migrations

- **Control plane (uKYC):**
  - `000055_institution_runtimes`: one row per institution node, holding its state, endpoint, certificate fingerprint and `file:`/`vault:` references. A CHECK refuses anything that isn't a reference. DELETE is revoked.
  - `000056_custody_migrations`: tracks each moved object as EXPORTED → VERIFIED → IMPORTED → GRACE → SHRED_ELIGIBLE, or FAILED. DELETE is revoked.
- **Institution node (its own database):** `000001_institution_node` creates:
  - `inst_customers`, `inst_accounts`, `inst_kyc_records`
  - `inst_documents`, `inst_document_claims`, `inst_block_claims`
  - `inst_credentials`, `inst_credential_openings`, `inst_verification_attestations`
  - `inst_captures`, `inst_capture_grants`, `inst_release_nonces`

  Every content column is a `bytea` envelope.

All migrations are additive. None of them changes an existing table.

## 5. Institution-node architecture

```
                 uKYC control plane (api-gateway, trust registry, institution_runtimes)
                    │  mTLS, client CN ukyc-core          ▲ institution_runtimes: refs only
          ┌─────────┴──────────┐                          │
   node-apex-bank-xxxx    node-nova-finance-yyyy     institution-provisioner (admin DSN)
   ukyc_inst_apex_…       ukyc_inst_nova_…
   storage/ keys/ tls/    storage/ keys/ tls/
   Valkey inst_apex_…     Valkey inst_nova_…
```

- Every institution runs the same binary. The only difference between nodes is their configuration (`config.json`).
- Each node has two listeners:
  - **Data plane** (`/v1/...`): TLS 1.3 with `RequireAndVerifyClientCert`. The handler admits only CN `ukyc-core`.
  - **App API** (`/app/v1/...`): the institution's own app, authenticated with its own bearer token.
- uKYC's core holds no institution database credential and no institution key. It holds only its client certificate.

## 6. Provisioning lifecycle

`PROVISIONING → DATABASE_READY → STORAGE_READY → CACHE_READY → KEYS_READY → SERVICES_READY → ACTIVE`. `FAILED`, `SUSPENDED`, `DECOMMISSIONING` and `DECOMMISSIONED` are allowed by the schema.

- Every step is idempotent:
  - the role is created or altered;
  - the database is created only if it is missing;
  - the key and token are made only if they are missing;
  - the CA is made once.
- A failed step records `last_error` and leaves the state where it was. The next sweep resumes from there.
- The services step writes the node config and issues the node certificate, then health-checks the node over mTLS. If the node is not running yet, the runtime stays at KEYS_READY and the reason is recorded.
- **Automatic provisioning.** With `INSTITUTION_NODES_PKI` set, `Governance.Register` inserts the runtime row in the same unit as the registration. `institution-provisioner` then sweeps any runtime that is not ready.
- **ACTIVE.** `Governance.Approve` refuses approval with `INSTITUTION_NODE_NOT_READY` until the node is SERVICES_READY. Approval then sets the runtime to ACTIVE in the same transaction.

## 7. Database topology

There is one PostgreSQL server. Each institution has its own role and database.

| Database | Owner | Who can CONNECT |
|---|---|---|
| `ukyc` | migrator | `ukyc_app` and others, as before |
| `ukyc_inst_<slug>` | `ukyc_inst_<slug>` (NOSUPERUSER, NOCREATEDB, NOCREATEROLE) | only the owner; `REVOKE ALL … FROM PUBLIC` |

- The node's DSN is in `<root>/<slug>/secrets/database.dsn` (mode 0600). The control plane stores only `file:<path>`.
- **Proven:** Apex's role cannot connect to Nova's database. Nova's role cannot connect to Apex's. Neither can connect to `ukyc`. `ukyc_app` cannot connect to Apex's database.

## 8. Storage topology

- Each institution has `<INSTITUTIONS_ROOT>/<slug>/storage/` (mode 0700). Captures are written there, encrypted under the node key, and indexed in `inst_captures`.
- uKYC reads a capture only through a grant:
  1. The core asks for a grant with `POST /v1/captures/{ref}/grants`.
  2. The node issues a one-minute, single-use token and stores only its SHA-256.
  3. The core fetches the capture with `GET /v1/captures/grants/{token}`.
  4. The core checks the capture's digest against the request.
- **Proven:** Nova's capture is in Nova's storage and nowhere else, and not in plaintext. Apex's storage stays empty.

## 9. Cache topology

- Each institution gets a Valkey ACL user, `inst_<slug>`, created with `reset on >pw ~<slug>:* &<slug>:* +@all -@admin -@dangerous`. Its password is in a file under the institution's directory.
- **Proven:** Apex's user can write `apex…:probe`, but gets `NOPERM` when it reads or writes Nova's namespace.

## 10. Key topology

| Key | Where | Used for |
|---|---|---|
| Node data key (32 bytes) | `<slug>/keys/node.key`, 0400 | AES-256-GCM envelopes on every content column. The AAD binds institution, object type, object id and node id |
| Node TLS key | `<slug>/tls/node.key` | Its data-plane server identity, CN = node id |
| uKYC core client key | `<pki>/core.key` | Its identity to nodes |
| Institution signing keys | Signing agent / OpenBao, as before | Credentials, attestations, status |
| uKYC presentation_binding | Trust agent | Release authorizations and reuse receipts. Its public key goes into each node's config |
| Relier one-time HPKE key | The relier's app | Opens the released package |

**Proven:** Apex's key opens Apex's ciphertext, and Nova's key fails on it.

## 11. Government signature path

1. uKYC pulls the government-signed document through `/ovd-sources` and verifies it against `document_issuer_keys`.
2. It stores the full signed bytes in the institution's node (`inst_documents`), with their plain SHA-256.
3. Government keys reach reliers through the registry's `DOCUMENT_ISSUER_KEY_CHANGED` entry and the snapshot's `DocumentIssuerKeys`.
4. The relier verifies the exact bytes it receives (`verifier.VerifySourceDocument`) using the key that was valid at the credential's receipt.

## 12. Apex verification attestation

- At issuance, Apex's signing agent signs a `VerificationAttestationPayload` under `CtxVerificationAttestation` with its credential key. The payload binds:
  - the credential id and its digest;
  - the document digest;
  - the document issuer key id;
  - the result, assurance level and policy version.
- The attestation is stored only in Apex's node (`inst_verification_attestations`). uKYC keeps only its digest (`credentials.attestation_digest`).

## 13. Identity anchor implementation

- `anchor` is internal to uKYC. It is resolved by an HMAC of the government subject token (`anchor.Index`).
- The credential carries `AnchorCommitment`, and uKYC's reuse receipt repeats it, so the relier checks that the two are equal.
- **Decentralization seam:** the anchor commitment is the identity block version's digest. It is a commitment, not an identifier, and it already sits in the credential and the receipt. A future decentralized layer could publish these digests without a schema change. No publication mechanism is built, and this work did not change the registry.

## 14. Identity block implementation

- Block versions are anchors in institution custody. The `identity_block_versions` row keeps the version digest. The claims live in the node (`inst_block_claims`).
- Each institution gets a pairwise relationship reference (`rel_…`) when it accepts a reuse. Nova stores that reference on its own customer (`inst_customers.ukyc_relationship_ref`).

## 15. Credential custody

- New credentials are written to the issuer's node: the signed bytes, signature, key id and registry receipt go to `inst_credentials`, and the openings go to `inst_credential_openings`.
- uKYC's `credentials` row holds the digest, status, lineage and receipt sequence, and `signed_bytes IS NULL`. The `credentials_custody_holds_nothing` CHECK enforces this.
- The demo asserts that uKYC's database holds no credential bytes for Apex's credential.

## 16. Reuse protocol

`POST /api/v1/reuse-requests`, implemented by `institutionreuse.Service.Reuse`, runs these steps in order:

1. Nonce check.
2. Control document verified (the government signature).
3. The relier's capture fetched from the relier's node through a grant, and its digest checked.
4. Fresh presence: liveness, and a face match to the document photo.
5. Anchor resolved.
6. Eligible credential selected.
7. Release authorization signed.
8. Issuer release.
9. Receipt.

Then `POST /api/v1/reuse-requests/{id}/acceptance`.

**Failure codes (as implemented):**

| Requested code | Implemented code | Where |
|---|---|---|
| GOVERNMENT_SIGNATURE_INVALID | same | intake and verifier |
| GOVERNMENT_KEY_UNKNOWN | same | verifier |
| DOCUMENT_DIGEST_MISMATCH | same | verifier |
| APEX_SIGNATURE_INVALID | `ISSUER_ATTESTATION_SIGNATURE_INVALID` | verifier. Codes don't name an institution |
| CREDENTIAL_SIGNATURE_INVALID | same | verifier |
| CLAIM_COMMITMENT_MISMATCH | `CLAIM_NOT_COMMITTED` / `SOURCE_COMMITMENT_DOES_NOT_OPEN` | verifier; left as is, also used by transfer |
| ANCHOR_MISMATCH | same | verifier |
| CREDENTIAL_REVOKED / CREDENTIAL_EXPIRED | same, plus `CREDENTIAL_NOT_ACTIVE` for suspended | verifier |
| INSUFFICIENT_ASSURANCE | `NO_ELIGIBLE_CREDENTIAL` | selection |
| CONSENT_INVALID, WRONG_AUDIENCE, WRONG_NONCE | same | verifier, receipt fields |
| AUTHORIZATION_EXPIRED | same | verifier and node |
| AUTHORIZATION_REPLAY | same | uKYC (nonce) and node (`inst_release_nonces`) |
| LIVENESS_FAILED, FACE_DOCUMENT_MISMATCH | same | uKYC and verifier |
| IDENTITY_NOT_RESOLVED | same | uKYC (no anchor) and verifier (subject discontinuity) |
| IDENTITY_AMBIGUOUS | not emitted | the anchor index is unique per subject token, so a match is never ambiguous |
| ISSUER_STORE_UNAVAILABLE | same | Apex offline |
| NOVA_STORE_UNAVAILABLE | `RELIER_STORE_UNAVAILABLE` | Nova offline. Codes don't name an institution |

## 17. Apex → Nova release protocol

`institution.ReleaseFrom` runs as the same code in the mock and in the node. The node receives `POST /v1/release` over mTLS from `ukyc-core`, then:

1. Verifies uKYC's release authorization: presentation_binding key, `CtxReleaseAuthorization`, strict parse, expiry, completeness.
2. Consumes the nonce once.
3. Checks the credential digest against the authorization.
4. Loads the exact document by digest.
5. Loads the attestation.
6. Selects only the authorized claim openings.
7. HPKE-seals everything (X25519, HKDF-SHA256, AES-256-GCM) to the relier's one-time key. The authorization is the binding.

uKYC forwards the package but cannot open it. The issuer node never learns who the relier is beyond the request id and audience in the authorization.

## 18. Nova verification sequence

`verifier.VerifyReuse` runs offline against the registry snapshot:

1. Opens the package with the one-time key.
2. Checks the credential signature and registry receipt.
3. Checks the government signature on the exact document.
4. Checks Apex's attestation: same key, same credential digest, same document digest and key id.
5. Checks the document digest, and that the credential's document commitment opens over it.
6. Checks control-document subject continuity.
7. Opens the claims.
8. Checks status (signed status list) and validity.
9. Checks uKYC's receipt: signature, request, audience, nonce, consent, capture, control document, expiry.
10. Checks that the anchor commitment is equal.
11. Checks presence. Nova's own result and uKYC's must both pass.

Every link has a failing counterpart in `TestReuseAsSpecified`.

## 19. Video/liveness architecture

- Nova's app records the short video into Nova's node: `POST /app/v1/captures`, encrypted in Nova's storage.
- uKYC fetches it once through a grant, checks its digest, and passes the media to the presence provider in memory. Nothing is persisted.
- The presence check is `institutionreuse.Presence`. In development this is `standin.ReusePresence`, marked as a stand-in. The real video liveness engine adapter is P1.12.
- The result (PASS/FAIL) and the capture digest are bound into uKYC's receipt.

## 20. Trust registry changes

None in this work. The earlier Phase 2B step 1 already uses the registry's existing `DOCUMENT_ISSUER_KEY_CHANGED` entry type and adds `DocumentIssuerKeys` to the snapshot. Nothing about the registry's structure, hash chain or signing changed. There is no ledger and no Fabric.

## 21. Backward compatibility

- **Legacy records.** `PLATFORM_LEGACY` rows are untouched and readable. `credential.MigrateLegacy` copies a legacy credential into the institution's node:
  1. export;
  2. check the digest against `credential_digest`;
  3. import;
  4. read back and check again;
  5. grace.

  It never rewrites the legacy row (the test asserts this). After grace the row is marked `SHRED_ELIGIBLE`, and nothing is destroyed.
- **The in-process mock still works.** `INSTITUTION_CUSTODY=1`, without nodes, keeps working. With neither setting, platform custody is unchanged.
- **Governance gating is opt-in** (`WithInstitutionNodes`), so existing flows are not blocked.

## 22. Test results

| Run | Result |
|---|---|
| `TestInstitutionNodes`: two real nodes; Demo 1–3; offline; databases, storage, cache, keys, legacy migration, mTLS | PASS |
| `TestReuseAsSpecified`: full chain plus 8 broken links refused; presence failures; replay | PASS |
| `TestInstitutionCustodyLeavesUKYCHoldingNoKYCData` | PASS |
| `internal/verifier`, `internal/domain/ovd`, `internal/api` (BOLA included) | PASS |
| `scripts/check.sh` on changed packages | PASS |
| golangci-lint (default and dev tag) | 0 issues |
| `scripts/verify.sh` | see the commit message for the final run |

Testing was kept minimal at the product owner's direction (build, vet, changed packages, targeted end-to-end tests).

## 23. End-to-end demo commands

```bash
# prerequisites: PostgreSQL and Valkey running, .env present
scripts/demo-institution-nodes.sh
# INSTITUTION_ADMIN_DSN defaults to postgres://$USER@localhost:5432/postgres

# running it as processes instead:
export APP_DSN=… PROVISIONER_ADMIN_DSN=… INSTITUTIONS_ROOT=$PWD/mock-institutions \
       INSTITUTION_NODES_PKI=$PWD/mock-institutions/pki VALKEY_ADDR=localhost:6379
go run ./services/api-gateway/cmd/institution-provisioner -once          # runtimes → KEYS_READY
NODE_CONFIG=mock-institutions/<slug>/config.json go run ./services/api-gateway/cmd/institution-node &
go run ./services/api-gateway/cmd/institution-provisioner -once          # → SERVICES_READY
INSTITUTION_NODES_PKI=… go run -tags dev ./services/api-gateway/cmd/api-gateway-dev
go run ./services/api-gateway/cmd/institution-provisioner -migrate-legacy <institution_id> -grace 720h
```

## 24. Remaining limitations

- **The governance path to provisioning is wired but not exercised by a test.** `TestInstitutionNodes` creates runtime rows with `provision.Register` directly; it does not go through `Governance.Register`/`Approve` with `WithInstitutionNodes`.
- **Single dev CA, file-based secrets and keys.** `vault:` refs are allowed by the schema but not implemented. In production, each step's mechanism (managed DB, bucket, KMS, deployment) is swapped behind the same states.
- **Nodes do not use their cache yet.** It is connected and isolated, but empty.
- **The node's authorization key is fixed at provisioning.** Rotating presentation_binding needs a config refresh.
- **Historical export covers credentials only.** Documents and block claims under legacy custody are not exported. Crypto-shred is not executed: the legacy rows are immutable by trigger, and destroying history needs a governed decision.
- **Phase 2B step 10 (KYC change propagation) is not built.** It still uses the legacy path.
- **Presence and liveness are stand-ins.** The real engine is P1.12.
- **The stand-in document carries one disclosable claim** (R-23).
- **The relier's uKYC block and reliance link after acceptance are not built.** Nova gets only its pairwise reference.
- **The `IDENTITY_AMBIGUOUS` and `INSUFFICIENT_ASSURANCE` codes are not emitted as such** (see §16).
- **The DECOMMISSIONING/DECOMMISSIONED and SUSPENDED transitions exist in the schema but have no code.**

## 25. Exact frontend integration contracts for the future phase

The frontend is not integrated in this phase. These are the contracts a future institution app would call.

**The institution's own node (app API, bearer `app.token`):**

| Method and path | Body | Response |
|---|---|---|
| `GET /app/v1/config` | — | `{institution_id, node_id}` |
| `GET /app/v1/customers?customer_ref=` | — | `{found, customer?}` |
| `POST /app/v1/customers` | `{customer_ref, ukyc_block_id?, ukyc_relationship_ref?}` | 201 `{customer_id}` |
| `POST /app/v1/customers/{id}/accounts` | `{product}` | 201 `{account_id}` |
| `POST /app/v1/captures` | `{capture_ref, media: base64}` | 201 `{capture_ref, capture_digest: base64url SHA-256}` |
| `POST /app/v1/kyc-records` | `{customer_id?, kind: INITIAL\|REUSE, ukyc_session_id?, ukyc_block_id?, credential_id?, reuse_request_id?, result: VERIFIED\|REJECTED\|ACCEPTED, detail?}` | 201 `{kyc_record_id}` |

**uKYC (tenant API key, OpenAPI `packages/shared-schemas/openapi/ukyc.yaml`):**

| Method and path | Purpose |
|---|---|
| Initial KYC: existing session and `/ovd-sources` routes | Unchanged; under institution custody the outputs land in the issuer's node |
| `POST /api/v1/reuse-requests` | Purpose, claims, control document, `capture_ref` + `capture_digest` (from the node's capture response), nonce, one-time HPKE public key, consent artefact. Returns the outcome, reason, sealed package, binding and receipt |
| `POST /api/v1/reuse-requests/{request_id}/acceptance` | The relier's verdict after `VerifyReuse`. Returns the pairwise `rel_…` reference to store on the node's customer |

**The relier-side verification** runs in the relier's backend (`internal/verifier`, `VerifyReuse`), never in a browser. It needs the one-time private key, the registry snapshot and the issuer's status list.
