# uKYC — Cloud Development → Production Plan

*Current agreed infrastructure, development workflow, compute strategy, storage, security, and
phase mapping.*

---

## 1. Executive Summary

The uKYC project uses a Mac with 16 GB RAM as the primary development machine. The cloud is not
a permanent development workstation during normal backend work. Cloud compute is introduced
primarily when Phase 3 ML workloads need additional CPU/GPU capacity, and permanent production
cloud infrastructure is deferred until Phase 6.

Source control stays Git/GitHub throughout development. Google Drive is a final archive/backup
location, not the live code repository. Large ML models, datasets, and artifacts are not
committed to Git — they use object storage or appropriate artifact storage when needed.

## 2. Core Infrastructure Principle

| Role | Primary location | Purpose |
|---|---|---|
| Development machine | Mac (16 GB RAM) | Primary coding, Docker, local services, testing, Claude Code, normal development |
| Cloud compute | On-demand cloud GPU/compute | ML training, evaluation, heavy inference, workloads exceeding the Mac |
| Source control | Private Git repository (GitHub) | Version history, branches, PRs, CI, recovery, collaboration |
| Archive / backup | Google Drive | Final source snapshot, release packages, documentation, selected artifacts |

## 3. Complete Development-to-Production Mapping

| Phase | Primary focus | Where it runs | Cloud compute | Target cost approach |
|---|---|---|---|---|
| 0 | Foundations | Mac | None | ₹0 additional cloud compute |
| 1 | Core walking skeleton | Mac | None | ₹0 additional cloud compute |
| 2 | Core hardening | Mac | None | ₹0 additional cloud compute |
| 3 | AI/ML platform | Mac + cloud when required | On-demand GPU/compute | Pay only for active ML use |
| 4 | Mock ecosystem | Mostly Mac | Occasional if ML tests need it | Low / usage-based |
| 5 | Trust mesh + ledger | Mostly Mac | Only if required | Low / usage-based |
| 6 | Production ops + scale | Production cloud | Permanent as justified | Based on measured production load |

## 4. Phase 0 — Foundations

Goal: establish boring, reproducible scaffolding on the Mac before adding complexity.

- Initialize the trimmed monorepo.
- Use Go for core backend services.
- Use PostgreSQL for the database and Valkey/Redis for cache and ephemeral state.
- Start shared contracts with JSON Schema + OpenAPI; add protobuf/gRPC later only when justified.
- Run PostgreSQL, Valkey, and the API gateway with Docker Compose.
- Use migration tooling and an initial CI pipeline for lint, unit tests, and builds.
- Define shared-schemas v0 for `VerificationSession`, `Evidence`, `Feature`, `ScoreResult`,
  `PolicyDecision`, and `AuditEvent`.

**Cloud requirement:** none. The 16 GB Mac is the primary development environment.

## 5. Phase 1 — Core Walking Skeleton

Goal: prove the complete single-institution pipeline with deliberately simple stand-ins.

- Session state machine: `CREATED → DOCUMENT_PENDING → DOCUMENT_VERIFIED → LIVENESS_PENDING →
  LIVENESS_VERIFIED → IDENTITY_PENDING → IDENTITY_VERIFIED → SCORING → DECISION_MADE`, plus
  terminal outcomes.
- API Gateway with tenant API-key authentication and Idempotency-Key support.
- Verification Orchestrator with provider interfaces and explicit Phase-1 stand-ins.
- Scoring Engine v1: Evidence → Signal → Feature → Hard Gates → Base Score → Bounded Adjustment
  → Clamp[0,1000] → Tier → Decision.
- Policy Engine v1 with `VERIFIED`, `MANUAL_REVIEW`, and `REJECTED` outcomes.
- PostgreSQL entities: Tenant, VerificationSession, Evidence, Feature, ScoreResult, Decision,
  AuditEvent.
- Tests for legal/illegal state transitions, deterministic scoring, bounds, hard gates, and
  end-to-end auditability.

**Cloud requirement:** none. Run the complete Phase-1 stack locally with Docker.

## 6. Phase 2 — Core Hardening

Goal: make the core engineering production-grade before ML and trust-mesh complexity.

- Document encryption using appropriate AEAD + public-key wrapping/HPKE design.
- Signed webhooks, timestamps, nonces/idempotency, replay prevention, retries, dead-letter
  handling.
- WebAuthn/passkeys through a vetted library and a `STEP_UP_REQUIRED` flow.
- Policy-engine conflict handling and configuration validation.
- Secrets removed from code, images, and logs.
- OpenTelemetry, structured logs, and an enforced PII-scrubbing boundary.
- Gateway rate limiting.
- Threat Model v1 covering major identity, session, webhook, credential, insider, and database
  threats.
- Property-based tests for scoring invariants.

**Cloud requirement:** none for normal development. The Mac remains the main environment.

## 7. Phase 3 — AI/ML Platform

Goal: replace stand-ins with real evidence generators while keeping ML separate from final
policy decisions.

**ML architecture:** Capture → quality → face detection/tracking → PAD/liveness →
temporal/injection detection → optional active challenge → ML signals → feature normalization
→ scoring engine → policy engine.

- Python/FastAPI + ONNX Runtime inference gateway.
- Face quality and passive liveness/PAD using a validated open model.
- Document OCR/classification/basic tamper signal, with each extracted field carrying value,
  confidence, source, and validation status.
- Face embeddings and calibrated 1:1 matching; no hard-coded biometric threshold.
- Feature Normalizer feeding real ML signals into score-v2.
- Model registry with model ID/version, artifact hash, dataset version, metrics, and approval
  status.
- Rollback path for previously validated models.
- Monitoring for latency, errors, and confidence distributions without logging raw biometric
  images.

### 7.1 ML Cloud Compute Strategy

The Mac remains the coding and orchestration machine. Cloud GPU/compute is an accelerator, not
a permanent requirement.

| Workload | Preferred location | Reason |
|---|---|---|
| ML source-code development | Mac | No special compute required |
| Lightweight ONNX inference | Mac first | Benchmark before paying for GPU |
| Model training | Cloud GPU | Use GPU only during active training |
| Heavy evaluation | Cloud GPU | Run large batches, then shut down |
| Heavy inference benchmarking | Cloud GPU | Measure throughput/latency under realistic load |
| Model artifacts | Object storage | Avoid putting large binaries in Git |

**Operating rule:** benchmark CPU first; use cloud GPU when measured workload requirements
justify it; shut down the GPU when the workload is complete.

## 8. Phase 4 — Mock Ecosystem / Adversarial Test Harness

Goal: stress the completed Core + ML system using provider-shaped mocks.

- Mock Identity Provider, Document Provider, Credit Bureau, Bank HSM/SoftHSM, and Webhook
  Receiver.
- Scenario injection: `SUCCESS`, `TIMEOUT`, `INVALID_SIGNATURE`, `MALFORMED_RESPONSE`,
  `LOW_CONFIDENCE`, `HIGH_RISK`, `REPLAY`, `DUPLICATE`, `PROVIDER_UNAVAILABLE`,
  `CONFLICTING_MODELS`.
- Contract tests against shared schemas.
- Explicit `UNKNOWN` states and no silent pass/zero defaults.
- No real-looking national ID numbers in mock data; use UUIDs.

**Cloud requirement:** primarily none. Use the cloud only when a specific ML/adversarial
workload needs extra compute.

## 9. Phase 5 — Multi-Institution Trust Mesh + Ledger

Goal: add privacy-sensitive cross-institution reuse and risk-signal propagation only after
Phases 0–4 are solid.

- Pairwise/institution-scoped identifiers; do not expose a universal global identifier to every
  institution.
- Blind indexing implemented honestly as keyed hashing/HMAC for deterministic matching, not as
  zero-knowledge.
- Consent engine: explicit, purpose-bound, recipient-bound, scope-bound, time-bound, revocable,
  and auditable.
- Cross-institution reuse and risk-signal propagation with independently enforced institution
  policies.
- Visibility matrix enforced as authorization policy.
- Evaluate hash-chained append-only PostgreSQL before adopting a permissioned blockchain.
- If blockchain is justified, keep PII, biometrics, documents, private keys, and secrets
  off-chain.
- Reject PII-shaped fields before ledger/chain writes.

**Cloud requirement:** the trust-mesh development environment can remain on the Mac using
simulated institutions. Production consortium infrastructure belongs later.

## 10. Phase 6 — Production Operations & Scale

Goal: move from a production-grade codebase to production-grade deployed infrastructure.

- Kubernetes, autoscaling, network policies, ingress, and production secrets through KMS/HSM.
- Complete threat-model pass across all defined threats.
- Measured load testing with p50/p95/p99 for API, scoring, liveness inference, and delivery.
- Defined RPO/RTO and tested backup restoration and key recovery.
- Formal compliance/legal review for actual target jurisdictions and relying-entity types.
- SDK expansion after API contracts stabilize.

## 11. Source Code and Storage Lifecycle

GitHub is the live source-of-truth throughout development. Google Drive is an archive/backup
layer.

| Asset | Live location | Git? | Google Drive? |
|---|---|---|---|
| Go/Python source | Mac + Git repository | Yes | Final archive |
| OpenAPI/JSON schemas | Git repository | Yes | Final archive |
| Docker/OpenTofu configs | Git repository | Yes | Final archive |
| PostgreSQL/Valkey runtime data | Local runtime | No | No |
| Large ML model files | Object/artifact storage | No | Selected backups |
| Datasets | Object/artifact storage | No | Archive only where appropriate |
| Secrets/private keys | Secret manager / secure local mechanism | Never | Never |
| Production database | Production infrastructure | No | Backups only |
| Production documents | Production object storage | No | Controlled backups only |

## 12. Claude Code Workflow

Claude Code is a development assistant/worker operating against the development repository and
development environment, not an unrestricted production operator.

- Claude works on the active Git repository.
- Changes are tested locally or in a controlled cloud ML environment.
- Changes are committed on branches and reviewed through the normal Git workflow.
- CI validates build, tests, security checks, and other required gates.
- Production changes require controlled deployment and human review.
- Production credentials should not be broadly exposed to the coding agent.

## 13. Cost Strategy

The cost objective is to avoid paying for cloud compute while the work is comfortably handled
by the 16 GB Mac. The largest variable cost is GPU usage during Phase 3.

| Stage | Expected cloud usage | Indicative monthly strategy |
|---|---|---|
| Phases 0–2 | No cloud compute required | ₹0 additional cloud compute |
| Phase 3 light ML | Occasional GPU | Roughly ₹1,000–₹5,000 depending on hours/provider |
| Phase 4 | Mostly local; occasional ML compute | Roughly ₹0–₹2,000 additional, usage dependent |
| Phase 5 | Mostly local simulation | Roughly ₹0–₹3,000 additional, usage dependent |
| Phase 6 | Permanent production infrastructure | Determine from measured traffic, ML load, availability, DR, and compliance needs |

These are planning ranges, not fixed quotes. Actual cloud bills depend on provider, region,
instance type, storage, GPU hours, networking, and utilization.

## 14. Recommended Development Workflow

1. Develop Core on the Mac.
2. Commit frequently to the private Git repository.
3. Keep the environment reproducible with Docker Compose and versioned configuration.
4. Reach Phase 3 before paying for significant ML compute.
5. Benchmark ONNX/CPU inference on the Mac.
6. When CPU is insufficient, start an on-demand cloud GPU and run the ML workload.
7. Store model artifacts outside Git; retain hashes and metadata in the model registry.
8. Shut down cloud GPU resources when training/evaluation is complete.
9. Return to the Mac for Mocks and Trust Mesh development.
10. At Phase 6, choose the production cloud/KMS architecture based on measured requirements
    rather than assumptions.
11. At project milestones, export a complete project snapshot to Google Drive as an archive.

## 15. What Should NOT Be Done

- Do not use Google Drive as the active source-control system.
- Do not commit secrets, private keys, biometric images, production documents, or large model
  binaries to Git.
- Do not keep an expensive GPU running 24/7 during ordinary development.
- Do not move the whole project to Kubernetes early just because Kubernetes is in the eventual
  stack.
- Do not treat ML output as the final VERIFIED/REJECTED decision.
- Do not assume a blockchain is necessary before Phase 5's explicit evaluation.
- Do not expose unrestricted production credentials to Claude Code.
- Do not call the development environment production infrastructure; production deployment is
  a Phase 6 concern.

## 16. Final Target Architecture

- **Phases 0–2:** Mac → Docker → Core application + PostgreSQL + Valkey.
- **Phase 3:** Mac → ML code + on-demand cloud GPU for training/heavy inference.
- **Phase 4:** Mac → Core + ML + adversarial mock ecosystem.
- **Phase 5:** Mac → simulated multi-institution trust mesh + ledger decision.
- **Phase 6:** Production cloud → Kubernetes/compute + ML + PostgreSQL + Valkey + object
  storage + KMS/HSM + observability + DR.

## 17. Current Decision Summary

| Decision | Current choice |
|---|---|
| Primary development machine | Mac with 16 GB RAM |
| Normal backend compute | Mac |
| ML heavy compute | On-demand cloud GPU |
| Primary source control | Git/GitHub private repository |
| Final archive | Google Drive |
| Local services | Docker Compose |
| Database | PostgreSQL |
| Cache/ephemeral store | Valkey/Redis-compatible cache |
| ML runtime | Python + PyTorch + ONNX Runtime |
| Production cloud provider | Not pre-decided; choose in Phase 6 based on measured needs |
| Kubernetes | Deferred until production/scale requires it |
| Blockchain | Evaluate in Phase 5; PostgreSQL hash-chain remains the simpler default |
| Production secrets | KMS/HSM or appropriate production secret-management system |
| Cloud spending philosophy | Pay for compute only when the roadmap/workload requires it |

## 18. Roadmap Alignment

This plan preserves the roadmap's solo-developer sequence: Core → ML → Mocks → Trust Mesh →
Production Ops. It preserves the principle that each phase should be reproducible, tested, and
honest about its guarantees, and that production operations, cloud provider selection, and
full-scale infrastructure should not be prematurely fixed.
