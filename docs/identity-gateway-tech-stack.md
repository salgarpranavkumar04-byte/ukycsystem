# B2B Identity Gateway — Detailed Tech Stack

**As of:** September 2026. Versions below are current as of this writing — re-verify anything with a version number before you actually `go get` / `pip install` it, since several of these move monthly.

**Companion to:** `identity-gateway-roadmap.md` (phase plan). This document answers "which exact tool/library/version" for each box in that plan.

---

## 1. Stack at a Glance

| Layer | Choice | Version (current) | Introduced |
|---|---|---|---|
| Core backend language | Go | 1.27.x | Phase 0 |
| Primary database | PostgreSQL | 18.x (18.6) | Phase 0 |
| Ephemeral/cache store | Valkey | 9.x | Phase 0 |
| API contracts | OpenAPI 3.1 + JSON Schema | — | Phase 0 |
| Internal RPC | gRPC + Protocol Buffers | — | Phase 3 |
| Credential signing + encryption at rest | Go stdlib (`crypto/ed25519`, `crypto/aes`, `crypto/cipher`) | — | **Phase 1A** (library), **1B** (issuer signing) |
| HPKE push delivery | Cloudflare CIRCL (RFC 9180) | — | Phase 2 |
| Passwordless auth | WebAuthn (`go-webauthn`) | — | Phase 2 |
| ML language | Python | 3.13.x | Phase 3 |
| ML training | PyTorch | 2.13.x | Phase 3 |
| ML serving | ONNX Runtime | 1.29.x | Phase 3 |
| ML API framework | FastAPI + Uvicorn | — | Phase 3 |
| IaC | OpenTofu | 1.12.x | Phase 6 (light use earlier) |
| Secrets/KMS | OpenBao | 2.x | Phase 2 (real use); Phase 0 path only; **Phase 1A local keyring under `SECRETS_PATH`** |
| Orchestration | Kubernetes | current cloud-supported minor | Phase 6 |
| Observability | OpenTelemetry + Grafana stack | — | Phase 2 (light), Phase 6 (full) |
| Threshold signing (if ever needed) | Rust + `frost-ed25519` (ZF FROST), isolated service | — | Phase 5, evaluate first |
| Ledger | Postgres hash-chain by default; Hyperledger Fabric only if justified | — | Phase 5, evaluate first |

---

## 2. Core Backend — Go

- **Language: Go 1.27.x.** Current stable is 1.27.0 (August 2026), patched to 1.27.1. Go's compatibility promise means this is a safe pin; bump minor versions freely.
- **HTTP layer:** Go's standard-library `net/http` now has method+path pattern routing built in (since 1.22) — for a solo dev, this is enough for the API Gateway without pulling in a full framework. Add `go-chi/chi` only if you find yourself wanting middleware composition the stdlib doesn't give you cleanly. Avoid heavier frameworks (Gin, Echo, Fiber) — more surface area than a security-sensitive service needs.
- **Database driver:** `jackc/pgx` (v5) — actively maintained, faster than `lib/pq`, native support for Postgres-specific types you'll want (arrays, JSONB, COPY).
- **Migrations:** `golang-migrate/migrate`.
- **Validation:** `go-playground/validator` for request-struct validation.
- **Config:** plain environment variables + a thin typed wrapper (e.g. `kelseyhightower/envconfig` or a 30-line struct-tag loader you write yourself). Don't reach for Viper for a single service — it's more machinery than you need and makes config sources less obvious.
- **Testing:** stdlib `testing` + `stretchr/testify` (`assert`/`require`).
- **Property-based testing (for the scoring engine):** `pgregory.net/rapid` — modern, well-maintained, better shrinking behavior than the older `gopter`. This is what implements §54's "0 ≤ score ≤ 1000, no NaN, hard-reject always wins" style properties.
- **Linting:** `golangci-lint` in CI, non-negotiable from Phase 0.
- **Security scanning:** `govulncheck` (official Go tool) in CI from Phase 2 onward.

---

## 3. Databases & Storage

- **Primary store: PostgreSQL 18.x.** Latest stable is 18.6 (August 2026); 19 exists only as a beta — don't run beta Postgres in anything you call production. Postgres 18's async I/O improvements and the continued maturity of its JSON/JSONB handling are enough reason to start here rather than pinning to 17 for "stability" — 18 has been out long enough to be the safe default.
- **Ephemeral/cache store: Valkey, not Redis.** Redis Ltd. relicensed away from permissive open source in 2024 (through SSPL/RSAL, then AGPLv3 from mid-2025); Valkey is the BSD-3, Linux-Foundation-governed fork that every major cloud provider backs, is now the default cache package on current Ubuntu/Debian/Fedora, and benchmarks show it's at least as fast. Wire-protocol compatibility means you can use the same Go client (`redis/go-redis`) against it. For a commercial identity-verification product that enterprise customers will run vendor/license review on, avoiding an AGPLv3 dependency in your runtime path is a real, practical reason to pick Valkey — not just a licensing preference.
- **Encrypted document staging:** short-lived object storage (MinIO locally, your cloud provider's object store — S3/GCS-compatible — in production) for the brief window between "document packaged" and "delivered + purged." This should never become a long-term store; it exists to satisfy §37's `PROCESS → DELIVER → PURGE` model, not to replace it.
- **Do not** introduce a document/NoSQL database "for flexibility" — every entity in this system (§42) is well-structured and relational; JSONB columns in Postgres cover the few genuinely semi-structured fields (e.g. provider-specific raw payloads you're normalizing away from anyway).

---

## 4. API & Contracts Layer

- **External REST API:** OpenAPI 3.1, written by hand as the source of truth in `/packages/shared-schemas/openapi`. Generate Go server interfaces and client stubs from it with `oapi-codegen` — this keeps the contract, not the code, authoritative, which matters even solo (it's what lets you regenerate the web SDK's client without hand-editing it).
- **Webhook/event payload validation:** JSON Schema, validated at the boundary with `santhosh-tekuri/jsonschema`.
- **Institution policy files (Phase 1A):** YAML, parsed with `go.yaml.in/yaml/v3` (the YAML organisation's maintained v3 line) and validated against an embedded JSON Schema with the same `santhosh-tekuri/jsonschema`, then decoded strictly with unknown fields refused. Chosen over JSON so operators can comment their rules; the digest recorded on each decision is over the file's exact bytes, comments included. See `docs/phase-1/09-scoring-and-policy-boundaries.md` §28.3.
- **Internal RPC (introduced Phase 3, when `ml-inference-gateway` becomes a separate process):** gRPC + Protocol Buffers, linted for breaking changes with `buf`. Don't introduce gRPC before you have a second real internal service to talk to — Phase 0–2 core-only doesn't need it.
- **API versioning:** path-based (`/api/v1/...`) per §75, enforced by the OpenAPI spec's server structure, not by convention alone.

---

## 5. Cryptography

- **Phase 1–2 (everything except threshold signing / selective disclosure):** Go standard library (`crypto/ed25519`, `crypto/ecdh` for X25519, `crypto/cipher` + `crypto/aes` or `golang.org/x/crypto/chacha20poly1305`) plus `golang.org/x/crypto` for HKDF.
- **Amendment (2026-09-16, ADR-001/ADR-008/ADR-010 accepted).** Real cryptography starts in **Phase 1**, not Phase 2:
  - **Phase 1A:** AES-256-GCM envelope encryption at rest (per-object DEK, per-institution/purpose KEK behind a `KeyProvider` interface, split associated data), strict RFC 8785 JCS canonicalisation, SHA-256 and HMAC-SHA-256 utilities. Key custody in Phase 1A is a **local keyring under `SECRETS_PATH`**, which refuses to start when `ENV=prod`.
  - **Phase 1B:** Ed25519 credential and status-list signing, held in per-institution **signing-agent** processes (ADR-018); the core never loads a bank signing key.
  - **Phase 2 is unchanged in substance:** it moves custody into OpenBao Transit, adds HPKE push delivery and WebAuthn holder binding. Nothing in Phase 1 pre-empts those.
  - Rationale and the full boundary: [`docs/phase-1/07-encryption.md`](phase-1/07-encryption.md) and [`docs/phase-1/06-signatures-trust-registry-keys.md`](phase-1/06-signatures-trust-registry-keys.md).
- **HPKE for document-package key wrapping (§35):** `cloudflare/circl` implements RFC 9180 HPKE in Go — use this rather than hand-composing X25519+HKDF+AEAD yourself. It's vetted, versioned, and gives you the "properly designed public-key mechanism" the spec insists on instead of "AES with the bank's public key."
- **WebAuthn/passkeys (§33):** `go-webauthn/webauthn` — actively maintained, handles challenge generation, origin/RP-ID validation, and counter tracking so you're never hand-rolling FIDO2 cryptography.
- **Local HSM simulation (Phase 4, mock bank HSM, §69):** SoftHSM2 + `miekg/pkcs11` Go bindings — gives your mock the same PKCS#11 interface contract a real HSM integration would eventually use.
- **Rust, FROST, BBS+ — deferred to Phase 5, and only if justified then:**
  - If threshold signing is genuinely needed once real consortium members exist, use the Zcash Foundation's `frost-ed25519` (part of the `frost-core` family) — the most actively maintained, audited FROST implementation available.
  - Recommend wrapping it as a **small standalone Rust service** (gRPC or HTTP) rather than a `cgo` FFI boundary into the Go binary. A clean process boundary is easier for one developer to reason about, test, and deploy independently than a cross-language FFI link inside your main binary.
  - BBS+/selective disclosure: do not pre-select a library. When (if) a genuine "prove age ≥ 18 without revealing DOB" use case is real and scoped, evaluate `docknetwork/crypto` and the `zkcryptography`/arkworks ecosystem against that specific statement/witness/proof spec (§32) at that time — picking a ZK library before you have a concrete statement to prove is exactly the "FROST because it sounds right" mistake the source spec warns against.

---

## 6. AI / ML Platform (Phase 3)

- **Language: Python 3.13.x** for the ML services. Python 3.14 is current stable (3.14.7 as of August 2026) and has real improvements (official free-threading support), but ML-ecosystem library compatibility (some PyTorch ecosystem packages, CUDA toolchains) typically lags a young major version by several months — 3.13 is the safer choice for an ML service you want to actually ship, not the newest possible interpreter for its own sake. Revisit 3.14 once your key dependencies confirm full support.
- **Training/experimentation:** PyTorch 2.13.x (current stable, July 2026).
- **Inference:** export trained models to ONNX; serve with **ONNX Runtime 1.29.x** (CPU execution provider for MVP; add the CUDA or TensorRT execution provider only once GPU inference is actually needed for latency/throughput — don't provision GPU infrastructure before Phase 3 proves you need it).
- **Serving framework:** FastAPI + Uvicorn for the `ml-inference-gateway` (§59's inference API).
- **Model serving at scale (Phase 6 only, if needed):** NVIDIA Triton Inference Server — don't adopt this for the MVP; a FastAPI + ONNX Runtime process comfortably serves single-digit-institution traffic, and Triton's operational complexity (model repository layout, its own deployment lifecycle) isn't worth paying for until load testing (§55) actually shows you need it.
- **Face detection/landmarks:** MediaPipe Face Landmarker (Apache-2.0, genuinely permissive) as the Phase-3 starting point. Whatever you choose here, treat license verification as a required step, not a formality — a number of otherwise-popular face-recognition repos ship pretrained weights under research-only or non-commercial licenses even when the code itself is MIT/Apache. Confirm the weight license, not just the repo license, before anything touches production.
- **OCR / document AI:** evaluate `docTR` and `PaddleOCR` (both open, both permissively licensed at the code level) for the Phase-3 document pipeline; same weight-licensing caveat applies to any pretrained checkpoint you pull in.
- **Model registry:** a Postgres table (§44) is genuinely sufficient at this scale — don't stand up MLflow or a dedicated registry service until Phase 6 makes the operational overhead worth it.
- **Async ML task queue (Phase 3–4, for non-synchronous work like deeper document analysis, §60–61):** Valkey Streams is enough at this scale. Don't introduce Kafka — the spec explicitly warns against choosing it "because it's popular" (§61), and a two-service, single-operator system has no ordering/replay requirement that justifies its operational cost.

---

## 7. SDKs (detail deferred; targets noted for later phases)

- **Web SDK (first SDK built, tail end of Phase 2 / start of Phase 3):** TypeScript, built with `tsup` or Vite library mode. Runtime target is the browser; your build tooling runs on **Node.js 24 (current Active LTS)** — Node 26 is out but won't hit LTS until October 2026, so build on 24 for now.
- **No Rust/WASM in the web SDK for the MVP.** Nothing in the Phase 1–3 client-side surface (WebAuthn calls, capturing camera frames for upload) needs client-side cryptographic computation heavy enough to justify a WASM boundary. Add it only if a specific, real requirement appears — not because the source spec mentions it as a possibility.
- **iOS (Swift), Android (Kotlin), React Native, Flutter:** explicitly out of scope until the roadmap's Phase 6, once the core API contract has been stable for a while. Building five SDKs against a contract that's still moving is wasted rework.

---

## 8. Infrastructure & Deployment

- **Local development:** Docker Compose (Postgres, Valkey, api-gateway, and — from Phase 3 — the ml-inference-gateway).
- **Infrastructure-as-code: OpenTofu, not Terraform.** HashiCorp moved Terraform to the Business Source License in 2023 (now under IBM, which acquired HashiCorp in 2025); OpenTofu is the MPL-2.0, Linux-Foundation-governed fork, fully compatible with Terraform's HCL and module ecosystem, current stable 1.12.3. For a product that will go through enterprise vendor-security and license review, there's no upside to carrying a BSL dependency in your deployment tooling when a fully compatible OSI-licensed alternative exists.
- **Secrets/KMS: OpenBao, not Vault** — same reasoning. Vault's OSS edition is also BSL-licensed post-2023; OpenBao is the MPL-2.0, Linux-Foundation fork (current 2.5.x), API-compatible, with IBM engineers among its contributors. If you later need a specific Vault Enterprise feature (e.g. DR replication) that OpenBao doesn't have, that's a deliberate, informed switch to make then — not a default to start from.
- **Orchestration (Phase 6):** Kubernetes. Don't pin a specific minor version in this document — pick whatever your cloud provider's managed offering currently supports (typically N or N-1 behind upstream latest) at the time you actually deploy; Kubernetes minors churn roughly every four months and a number written today will be stale by Phase 6.
- **Container/dependency scanning:** Trivy or Grype for container images, `govulncheck` for Go, `pip-audit` for Python — wired into CI from Phase 2.

---

## 9. Observability

- **Instrumentation:** OpenTelemetry SDKs for both Go and Python, from Phase 2.
- **Phase 1:** structured stdout logs (JSON) and Go's built-in `pprof` are enough — don't stand up a full observability stack before there's a second service worth correlating traces across.
- **Phase 2 onward:** self-hosted Grafana stack (Tempo for traces, Loki for logs, Prometheus for metrics, Grafana for dashboards) via Docker Compose, or a hosted option (e.g. Grafana Cloud's free tier) if you'd rather not operate four extra services solo. Either is fine — the important thing is trace_id/session_id/tenant_id propagation working end-to-end (§44), not which UI you look at.
- **PII scrubbing:** enforced at the logging *library* boundary (a wrapper that strips/hashes known-sensitive field names before anything is emitted), not as a code-review convention people have to remember.

---

## 10. Ledger / Consortium (Phase 5 — evaluate before adopting)

- **Default:** a hash-chained, append-only PostgreSQL table. Each row stores a hash of the previous row plus its own content hash and signature — this gives you tamper-evidence and immutability semantics without a second piece of infrastructure to operate.
- **If a real permissioned ledger later proves justified** (multiple genuinely independent institutions requiring their own governance/nodes): Hyperledger Fabric is the closest fit to the "permissioned, multi-org, private channel" shape described in the source spec. But its operational surface (Fabric CA, ordering service, per-org peer lifecycle, channel management) is substantial for one person — if you get here, seriously evaluate a managed Fabric offering over self-hosting before committing to running it yourself.
- **Do not** adopt Substrate or Cosmos SDK/CometBFT for this use case — those are built for public, token-incentivized consensus among mutually distrusting, permissionless validators. A consortium of known, contractually-bound financial institutions is a permissioned-identity problem, which is exactly what Fabric (or the simpler Postgres hash-chain) is built for.

---

## 11. Testing Tools Summary

| Kind | Tool |
|---|---|
| Go unit/integration | `testing` + `testify` |
| Go property-based | `pgregory.net/rapid` |
| API contract validation | OpenAPI validation middleware (`kin-openapi`) in CI |
| Event/webhook schema validation | JSON Schema in CI |
| Load testing | `k6` — scriptable, good local DX; measure real p50/p95/p99, don't estimate them (§55) |
| Go security (SAST) | `gosec` |
| Dependency vulnerability scanning | `govulncheck` (Go), `pip-audit` (Python), Trivy/Grype (containers) |

---

## 12. Explicit Non-Goals (don't introduce these until the roadmap says so)

- Kafka — no ordering/replay requirement justifies it yet; Valkey Streams covers Phase 3–4.
- Hyperledger Fabric / any blockchain — evaluate in Phase 5 with real institution counts in hand, not before.
- NVIDIA Triton — a FastAPI + ONNX Runtime process is enough until load testing says otherwise.
- Rust/FROST, cgo FFI — no threshold-signing use case exists before Phase 5.
- BBS+/ZK libraries — no selective-disclosure use case is scoped yet.
- Kubernetes — Docker Compose is the right tool through Phase 0–5; don't pay Kubernetes's operational tax before Phase 6's actual scale requirement exists.
- A service mesh, multi-region deployment, or multi-cloud — none of these are implied by anything in the current phase plan.

---

## 13. Licensing Pattern Worth Noticing

Three separate pieces of this stack (Terraform → OpenTofu, Vault → OpenBao, Redis → Valkey) hit the same fork story: a widely-used open-source infrastructure tool relicensed under a source-available license (BSL or SSPL/AGPL) between 2023–2025, and a Linux-Foundation-governed, fully-compatible, genuinely open fork emerged and is now the safer default for new projects. This isn't a coincidence to route around case by case — it's worth keeping as a standing bias for the rest of this build: when picking infrastructure for a product that regulated enterprises will put through vendor and license review, prefer the OSI-approved fork over the relicensed original wherever the two are genuinely compatible, and re-check this bias each time you add a new infrastructure dependency, since the landscape keeps shifting.
