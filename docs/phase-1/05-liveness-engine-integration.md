# uKYC Phase 1 — Liveness Engine Integration

> **Status:** Accepted 2026-09-16 — implementation baseline; contract in Phase 1A, adapter and conformance tests in Phase 1B. See [README](README.md).
> Related: [ADR-013](adr/ADR-013-ml-engine-separated-from-kyc-policy.md), [ADR-024](adr/ADR-024-liveness-provider-contract-v1.md).
> Engine paths below are relative to `~/Desktop/liveness/test 1/kyc-liveness-system/` (outside this repo).

## 19. Liveness Engine Integration

### 19.1 Current Engine Assessment

The `kyc-liveness-system` is a real, growing specialist codebase developed in Google Colab; it is not a
hypothetical future component. This package does **not** redesign uKYC as though the engine were a fake
stand-in. It also does not pretend the engine can produce KYC evidence today.

| Subsystem (BL Appendix A) | What the code actually does | Evidence | Integration implication |
|---|---|---|---|
| FastAPI service | `POST /v1/registration` (`user_id`, `full_name`, `phone_number`, `video`), `POST /v1/authentication` (`video`), `GET /health`, `GET /metrics`; no authentication | `app/api/routes_registration.py:21-27`, `app/api/routes_authentication.py:21-25`, `app/main.py:73-75` | API shape must change; service auth required |
| Internal state machine | Terminal states include decisions (`AUTHORIZED`, `UNAUTHORIZED`, `SPOOF_REJECTED`, `REGISTERED`) | `app/state_machine.py:16-45` | Must return signals, not decisions |
| Quality control | Laplacian blur average; below 80.0 → terminal `FALSE_ALARM_RETRY` | `app/pipeline/quality_control.py:19-22`, `app/pipeline/orchestrator.py:183-189` | Becomes a quality signal and `UNKNOWN(LOW_QUALITY)` reason |
| Face detection / tracking | SCRFD per frame, largest box; **no identity tracking across frames** (every frame independent) | `app/pipeline/face_detector.py:38-49` | Cannot assert single-face-throughout; split-capture risk |
| Spatial liveness | ConvNeXt-Large on one middle crop; head untrained unless a checkpoint is passed | `app/pipeline/liveness_spatial.py:32-46`, `orchestrator.py:203-204` | Unvalidated |
| Temporal liveness | 5-zone RGB-mean STMap → `r3d_18(weights=None)`, i.e. **random weights** without a checkpoint; landmarks ignored | `app/pipeline/liveness_temporal.py:37-49`, `:58` | Unvalidated; README claim of Kinetics weights is incorrect |
| Fusion | Two scalars broadcast into constant token sequences through a cross-attention head; ViT-Large backbone loaded but never executed | `app/pipeline/fusion.py:37-57` | Output is not meaningful fused evidence yet |
| Anchor selection | Top-5 sharpest crops | `orchestrator.py:219-223` | Reusable |
| Identity extraction | ArcFace (InsightFace `antelopev2` / `buffalo_l`) mean "super embedding"; re-runs detection on crops and raises `ValueError` if none | `app/pipeline/identity.py:30-42` | Reusable for 1:1 after fixing the error path; weights licence blocker |
| Vector store | ChromaDB global collection; id = raw `user_id`; metadata = plaintext `full_name`, `phone_number`; 1:N nearest neighbour; distance ≤ 0.40 → authorized | `app/storage/vector_store.py:41-57`, `orchestrator.py:119-123`, `:149-160` | **Must not be used by uKYC** (cross-institution biometric search + PII) |
| Redis frame buffer | Implemented but **not in the request path** (routes decode into memory); Redis exposed without password in compose | `app/storage/redis_cache.py`, `app/api/routes_authentication.py:29-32`, `docker-compose.yml:4-17` | Remove from the uKYC-mode dependency set |
| Metrics / logging | Prometheus histograms of liveness scores and match distances on public `/metrics`; JSON logs | `app/core/metrics.py`, `app/main.py:73-75` | Protect `/metrics`; score distributions are sensitive operational data |
| Tests | FSM and blur tests only | `tests/` | Needs contract conformance suite |
| Newest work (Colab master notebook) | Runtime patches add checkpoint paths; training for spatial, temporal and fusion; EER threshold sweeps; pins `insightface==2.0`, `onnxruntime-gpu==1.30.0` (repo pins 0.7.3 / 1.18.1) | `kyc_liveness_colab_master.ipynb` §05, §17–22 | Promote patches into the service; calibrated thresholds become candidate `thresholds-v*`, labelled by dataset |

**Verdict.** The engine is a promising specialist service with a sound high-level pipeline. It currently
violates the ML/core boundary in four ways: it emits decisions, holds policy thresholds, runs a global 1:N
gallery with PII, and has no provenance. As shipped it does not produce valid liveness evidence. Phase 1
therefore integrates via a **contract**, a **labelled stand-in**, and an **HTTP adapter** whose results are
always `UNVALIDATED_MODEL`.

### 19.2 Provider Contract v1

Transport in Phase 1 is HTTPS + JSON (gRPC arrives in Phase 3 per the tech stack). Service
authentication is mTLS or a bearer service token in dev. Every response is either a result or a
structured error `{code, message, retryable, request_id}`, never exception text.

#### Normative rules

| # | Rule |
|---|---|
| P1 | The provider **MUST NOT** return decisions (`PASS`, `FAIL`, `AUTHORIZED`, `REGISTERED`, …) or apply policy thresholds. It returns **signals**, assertions and provenance. |
| P2 | The provider **MUST NOT** persist captures, frames, crops, templates, embeddings, or any personal data beyond the request lifetime. Transient in-memory buffers are allowed. |
| P3 | The provider **MUST NOT** perform 1:N search or maintain a gallery in uKYC mode. |
| P4 | The provider **MUST** echo `challenge_id` and `server_nonce`, and report whether the challenge was observed (`TRUE` / `FALSE` / `UNKNOWN`). |
| P5 | The provider **MUST** report `single_face_throughout`, `face_track_id` and `frames_digest` for liveness, and `same_frames_as_liveness` for matches on a presentation capture. |
| P6 | The provider **MUST** return provenance: `provider_id`, `provider_version`, `model_id`, `model_version`, `weights_digest` (SHA-256 of loaded weight files), and `self_declared_class ∈ {STAND_IN, UNVALIDATED_MODEL, CANDIDATE_VALIDATED}`. The core decides the effective `provider_class`; a provider can never self-certify `VALIDATED`. |
| P7 | Poor input (blur, no face, multiple faces) is reported as signals and reason codes in a **successful** response, not as an error. Errors are reserved for transport, authentication and internal failure. |
| P8 | Requests are idempotent by `request_id` for 10 minutes: a repeated `request_id` with an identical body digest returns an identical response; a different body returns `409`. |
| P9 | Responses are signed by the provider's service key in Phase 1B (stand-in) and later (engine). The core verifies before creating evidence. |
| P10 | No similarity or liveness values are exposed on unauthenticated endpoints, metrics, or logs. |

#### `POST /v1/liveness:evaluate`

Request (metadata part; the capture is sent as a second multipart part):

```json
{
  "request_id": "req_01J…",
  "capture_id": "cap_01J…",
  "context": "CREDENTIAL_PRESENTATION",
  "challenge": {
    "challenge_id": "chl_01J…",
    "server_nonce": "base64url",
    "visual_code": "4K7Q",
    "active_sequence": ["TURN_LEFT", "BLINK", "TURN_RIGHT"]
  },
  "capture_format": "video/mp4",
  "capture_digest": "base64url(SHA-256(capture bytes))",
  "frame_timestamps_ms": [0, 33, 66],
  "limits": { "min_capture_ms": 3000, "max_capture_ms": 15000 }
}
```

Response:

```json
{
  "request_id": "req_01J…",
  "capture_id": "cap_01J…",
  "challenge_echo": { "challenge_id": "chl_01J…", "server_nonce": "base64url" },
  "provenance": {
    "provider_id": "kyc-liveness-system",
    "provider_version": "0.4.0",
    "self_declared_class": "UNVALIDATED_MODEL",
    "models": [
      { "model_id": "spatial-convnext-large", "model_version": "ckpt-2026-09-15", "weights_digest": "…" },
      { "model_id": "temporal-r3d18-stmap", "model_version": "ckpt-2026-09-15", "weights_digest": "…" },
      { "model_id": "fusion-head", "model_version": "ckpt-2026-09-15", "weights_digest": "…" }
    ]
  },
  "assertions": {
    "challenge_observed": "UNKNOWN",
    "single_face_throughout": true,
    "face_track_id": "trk_1",
    "frames_evaluated": 96,
    "frames_digest": "base64url(SHA-256 over evaluated frame hashes in order)"
  },
  "signals": [
    { "signal_id": "sig_1", "signal_type": "FACE_QUALITY", "value": 0.91, "confidence": 0.95, "quality": 0.91, "model_id": "blur-laplacian", "model_version": "1", "reason_codes": [], "observed_at": "…", "expires_at": "…" },
    { "signal_id": "sig_2", "signal_type": "LIVENESS_SPATIAL", "value": 0.88, "confidence": 0.70, "quality": 0.91, "model_id": "spatial-convnext-large", "model_version": "ckpt-2026-09-15", "reason_codes": [], "observed_at": "…", "expires_at": "…" },
    { "signal_id": "sig_3", "signal_type": "LIVENESS_TEMPORAL", "value": 0.81, "confidence": 0.60, "quality": 0.85, "model_id": "temporal-r3d18-stmap", "model_version": "ckpt-2026-09-15", "reason_codes": [], "observed_at": "…", "expires_at": "…" },
    { "signal_id": "sig_4", "signal_type": "LIVENESS_FUSED", "value": 0.86, "confidence": 0.65, "quality": 0.88, "model_id": "fusion-head", "model_version": "ckpt-2026-09-15", "reason_codes": [], "observed_at": "…", "expires_at": "…" }
  ],
  "reason_codes": [],
  "observed_at": "2026-10-02T11:03:55Z"
}
```

#### `POST /v1/match:verify-1to1`

Request:

```json
{
  "request_id": "req_01J…",
  "capture_id": "cap_01J…",
  "mode": "LIVE_TO_REFERENCE_TEMPLATE",
  "probe": { "capture_digest": "…", "face_track_id": "trk_1", "expected_frames_digest": "…" },
  "reference": {
    "kind": "TEMPLATE",
    "template_format": "arcface-512-l2",
    "template_model_id": "arcface-glintr100",
    "template_model_version": "…",
    "template_b64": "… (decrypted by core for this call only)"
  }
}
```

Supported modes:

- `LIVE_TO_REFERENCE_TEMPLATE`: holder match at transfer.
- `LIVE_TO_DOCUMENT_PHOTO`: initial identity match; the `reference.kind` is `IMAGE` and carries the OVD photo.

The probe capture is re-sent as a multipart part, so the provider stays stateless. It recomputes
`frames_digest` and must report `same_frames_as_liveness`.

Response: provenance as above, plus

```json
{
  "assertions": { "same_frames_as_liveness": true, "face_track_id": "trk_1", "template_compatible": true },
  "signals": [
    { "signal_id": "sig_9", "signal_type": "FACE_SIMILARITY", "value": 0.74, "confidence": 0.8, "quality": 0.9, "model_id": "arcface-glintr100", "model_version": "…", "reason_codes": [], "observed_at": "…", "expires_at": "…" }
  ],
  "reason_codes": []
}
```

If `template_compatible=false` (template produced by a different model), the core records
`UNKNOWN(HOLDER_REFERENCE_UNAVAILABLE)` and a re-enrollment is required. Templates are never converted
across models.

#### `POST /v1/templates:extract`

Used only at initial KYC with reuse-enrollment consent. Input: capture plus `face_track_id`. Output:
`{template_b64, template_format, template_model_id, template_model_version, quality}`. The provider does
not keep the template; the core encrypts it immediately (C4).

#### `GET /v1/model-info`, `GET /v1/health`

Authenticated. `model-info` returns the provenance list. `health` returns readiness without score data.

#### MLSignal v1

Extends the baseline `MLSignal`.

| Field | Type | Notes |
|---|---|---|
| `signal_id` | string | Unique within response |
| `signal_type` | enum | `FACE_QUALITY`, `LIVENESS_SPATIAL`, `LIVENESS_TEMPORAL`, `LIVENESS_FUSED`, `CHALLENGE_RESPONSE`, `FACE_SIMILARITY`, `MULTIPLE_FACES`, *(reserved)* `INJECTION_SUSPECTED`, `DEEPFAKE_SUSPECTED` |
| `value` | number [0,1] | Transport float; the core stores integer parts-per-million |
| `confidence` | number [0,1] | Model-reported; not calibrated until Phase 3 |
| `quality` | number [0,1] | Input quality relevant to this signal |
| `model_id`, `model_version` | string | Baseline fields |
| `reason_codes` | string[] | e.g. `BLUR`, `NO_FACE`, `MULTIPLE_FACES`, `FACE_LOST`, `CHALLENGE_NOT_OBSERVED`, `UNTRAINED_HEAD` |
| `observed_at`, `expires_at` | RFC 3339 | Baseline fields |

#### Error → evidence mapping (core side)

| Provider outcome | Check state | Evidence |
|---|---|---|
| 200 with signals | `COMPLETED` | `result` derived by the core `SignalInterpreter` with `thresholds_version` |
| 200 with `NO_FACE` / `BLUR` / `MULTIPLE_FACES` | `COMPLETED` | `UNKNOWN(LOW_QUALITY)` or `FAIL(MULTIPLE_FACES)` per thresholds config |
| 200 with `challenge_observed=FALSE` in `CREDENTIAL_PRESENTATION` | `COMPLETED` | `FAIL(CHALLENGE_NOT_OBSERVED)` |
| 200 with `challenge_observed=UNKNOWN` in `CREDENTIAL_PRESENTATION` | `COMPLETED` | `UNKNOWN(CHALLENGE_UNVERIFIED)`, unless dev policy flag `allow_unverified_challenge_dev=true` (default false; allowed only with `ENV=dev`) |
| 200 with `same_frames_as_liveness=false` or `single_face_throughout=false` | `COMPLETED` | `FAIL(CAPTURE_INTEGRITY)` |
| Response signature invalid | `COMPLETED` | `UNKNOWN(RESPONSE_SIGNATURE_INVALID)` + integrity alert |
| 4xx (auth, validation) | `ERRORED` | none; configuration alert (not retried) |
| 5xx, timeout, connection error | `ERRORED` / `TIMED_OUT` | none; retried up to cap, then core-produced `UNKNOWN(PROVIDER_UNAVAILABLE)` |

### 19.3 Required Engine Change List

Changes are made **in the engine's own repository**, not in this repo. Priority **M** = required before
the engine may be called by the uKYC adapter at all. **P3** = required before `provider_class` can be
`VALIDATED` (Phase 3).

| ID | Change | Why | Engine files | Priority |
|---|---|---|---|---|
| E1 | Replace decision terminal states (`AUTHORIZED`, `UNAUTHORIZED`, `SPOOF_REJECTED`, `REGISTERED`, `DUPLICATE_ENROLLMENT`) with signal responses; the internal pipeline FSM may stay but not leak to API | P1 | `app/state_machine.py:16-45`, `app/schemas.py:15-30`, `app/exceptions.py:22-61`, `app/pipeline/orchestrator.py:125-126`, `:155-160` | M |
| E2 | Remove policy thresholds from the decision path (`liveness_threshold`, `match_distance_threshold`); blur becomes a quality signal | P1, P7 | `app/config.py:20-22`, `orchestrator.py:184-189`, `:212-217`, `app/storage/vector_store.py:56-57` | M |
| E3 | Remove the ChromaDB gallery and 1:N `find_closest` from uKYC mode; implement stateless `match:verify-1to1` with a supplied reference | P3; [00 C2](00-baseline-critique.md#a-critical-findings) | `app/storage/vector_store.py`, `app/api/routes_authentication.py`, `orchestrator.py:138-171` | M |
| E4 | Remove `user_id`, `full_name`, `phone_number` from APIs, metadata and storage | P2; PII co-located with biometrics | `app/api/routes_registration.py:22-27`, `orchestrator.py:105-123`, `app/schemas.py:9-12` | M |
| E5 | Add `templates:extract` with no persistence | Enrollment by core under Bank A's KEK | `app/pipeline/identity.py:36-42` | M |
| E6 | Accept a challenge; echo it; detect the on-screen visual code and active sequence (initially may return `UNKNOWN`) | P4; replay resistance | New module; `orchestrator.py:177-224` | M (echo), P3 (detection) |
| E7 | Real face tracking across frames (IoU / embedding continuity), `single_face_throughout`, `face_track_id`, `frames_digest`; `same_frames_as_liveness` in match | P5; split-capture defence | `app/pipeline/face_detector.py:38-49`, `orchestrator.py:191-200` | M |
| E8 | Provenance in every response (model ids, versions, `weights_digest`, `self_declared_class`) | P6 | `app/main.py:40-62`, `app/pipeline/liveness_spatial.py`, `liveness_temporal.py`, `fusion.py`, `identity.py` | M |
| E9 | Load trained checkpoints in the service (promote notebook §05 patches); report `UNTRAINED_HEAD` and `self_declared_class=UNVALIDATED_MODEL` when absent; refuse to start outside dev without checkpoints | Untrained heads | `app/pipeline/liveness_temporal.py:55-62`, `liveness_spatial.py:32-39`, `fusion.py:37-49`, `app/main.py:46-53`, `app/config.py` | M |
| E10 | Fuse real branch embeddings, or document scalar fusion honestly and drop the unused ViT-Large backbone (VRAM) | Evidence meaning | `app/pipeline/fusion.py:27-57` | P3 |
| E11 | Service authentication on all endpoints; `/metrics` authenticated or bound to an internal interface | Unauthenticated biometric API | `app/main.py:66-77`, all routers | M |
| E12 | Structured errors; never return `internal error: {exc}` | Information leakage | `orchestrator.py:130-133`, `:165-168` | M |
| E13 | Enforce upload size and duration limits; stream uploads; request timeouts | DoS | `app/api/routes_*.py:29-32`, `app/config.py:50-51` | M |
| E14 | Never return similarity / distance on unauthenticated or client-facing paths; signals only to the authenticated core | Probe oracle | `orchestrator.py:156-160` | M |
| E15 | Use tracked landmarks for alignment instead of re-detecting on crops; low quality → reason code, not a 500 | Runtime failure | `app/pipeline/identity.py:30-34` | M |
| E16 | Aspect-ratio-preserving resize / letterbox | Distortion affects models | `app/pipeline/frame_ingestion.py:21-34` | P3 |
| E17 | Remove the Redis dependency from uKYC mode (stateless); if kept for research mode: password, no host port, purge after use | Unused and exposed | `app/storage/redis_cache.py`, `docker-compose.yml:4-17` | M |
| E18 | Replace InsightFace pretrained packs with weights licensed for commercial use before any non-research deployment; record the weight licence per model | Licence | `app/config.py:47`, `requirements.txt:10`, `scripts/download_models.py` | Blocker for pilots |
| E19 | Correct the README (temporal weights claim; TimeSformer status) | Accuracy | `README.md` | Low |
| E20 | Notebook data hygiene: no personal photos inside the project folder; no Drive persistence of crops or embeddings of real people; synthetic or licensed datasets only | Privacy | `ukyc_liveness_system.ipynb`, master notebook §17 | M |
| E21 | Reconcile dependency pins (notebook `insightface==2.0`, `onnxruntime-gpu==1.30.0` vs repo 0.7.3 / 1.18.1); Python version aligned with the tech stack (3.13) | Reproducibility | `requirements.txt`, `Dockerfile:1-10` | M |
| E22 | Add the uKYC contract conformance suite ([§19.5](#195-conformance-tests)) to engine CI | Contract stability | `tests/` | M |

### 19.4 Core-Side Adapter

```go
type LivenessProvider interface {
    Evaluate(ctx context.Context, req LivenessRequest) (LivenessResult, error)
}

type FaceMatcher interface {
    // Verify1to1 compares a probe capture with exactly one reference (template or document photo).
    Verify1to1(ctx context.Context, req MatchRequest) (MatchResult, error)
}

type TemplateExtractor interface {
    Extract(ctx context.Context, req TemplateRequest) (TemplateResult, error)
}
```

The baseline's `IdentityMatcher` is split: `FaceMatcher` with explicit modes, so a 1:N operation cannot
be expressed, plus `TemplateExtractor`.

| Concern | Adapter behaviour |
|---|---|
| Implementations | `providers/standin/livenessmatch` (dev, `STAND_IN`) and `providers/livenesshttp` (engine, `UNVALIDATED_MODEL`), selected by `LIVENESS_PROVIDER=standin\|engine` |
| Effective provider class | The adapter sets `UNVALIDATED_MODEL` for all engine results in Phase 1, regardless of `self_declared_class` |
| Timeouts | Evaluate 10 s, verify 5 s, extract 5 s (unmeasured defaults; Phase 6 measures) |
| Retries | Only on connection error or 503, once, same `request_id`; others go to the check attempt cap |
| Signature | Verify the provider response signature when the provider key is configured |
| Payload handling | Captures (C7) are decrypted into memory for the call only; references (C4) are unwrapped under `HOLDER_MATCH` authorization; buffers are zeroed after the call |
| Logging | Allowlist logging in `providers/*`: request id, capture id, status, latency, reason codes; never signals, templates or frames |
| Circuit breaker | Phase 2 |

### 19.5 Conformance Tests

Run by the core against any `LivenessProvider` / `FaceMatcher` implementation, and by the engine in its own CI.

| Test | Expectation |
|---|---|
| No decision vocabulary | Response JSON contains none of `PASS`, `FAIL`, `AUTHORIZED`, `UNAUTHORIZED`, `REGISTERED` as values |
| No 1:N capability | No endpoint accepts a probe without a reference; a `verify-1to1` without `reference` returns 400 |
| Statelessness | After extract/verify, provider storage (filesystem, Redis, vector DB) contains no new artefacts (container diff) |
| Challenge echo | `challenge_echo` equals request; a mismatched or missing echo is rejected by the adapter |
| Same-frames | Verify with a probe whose `frames_digest` differs from liveness → `same_frames_as_liveness=false` |
| Multiple faces | Two-face fixture → `single_face_throughout=false` or `MULTIPLE_FACES` signal |
| Provenance | All model entries present with non-empty `weights_digest` |
| Low quality | Blurred fixture → 200 with `BLUR` reason, not an error |
| Error hygiene | Forced internal error → structured error without stack or exception text |
| Auth | Unauthenticated call → 401; `/metrics` unauthenticated → 401 or not bound |
| Idempotency | Same `request_id` + body → identical response; different body → 409 |
| Limits | Oversized upload → 413 before full read |
| Template incompatibility | Template from another model → `template_compatible=false` |

### 19.6 Licensing and Model Provenance

| Item | Status | Action |
|---|---|---|
| InsightFace `antelopev2` / `buffalo_l` pretrained weights | Published for non-commercial research use | **Deployment blocker** for any pilot or production use; replace in Phase 3 with commercially licensed or self-trained weights; record in the risk register ([17 §46](17-risk-register-and-quality-assessment.md#46-risk-register)) |
| timm ConvNeXt / ViT ImageNet weights, torchvision Kinetics weights | Backbone starting points; licences must be checked per checkpoint | Record in the Phase 3 model registry |
| Anti-spoofing datasets named in the notebook (CASIA-FASD, Replay-Attack, OULU-NPU, SiW, CelebA-Spoof) | EULA-restricted, typically research-only | Training on them does not imply commercial rights to resulting weights; legal review before use |
| Model registry | Phase 3 (Postgres table per tech stack) | Phase 1 records `model_id`, `model_version`, `weights_digest` on evidence so Phase 3 can backfill approval status |

### 19.7 Responsibility Split

| Responsibility | Liveness engine | uKYC core |
|---|---|---|
| Frame decoding, quality, face tracking | ✔ | — |
| Spatial / temporal / fused liveness signals | ✔ | — |
| Challenge observation signal | ✔ | Issues the challenge; enforces single use and timing |
| Template extraction, 1:1 similarity | ✔ | Supplies the reference; encrypts templates |
| Thresholds, PASS / FAIL / UNKNOWN | — | ✔ (`thresholds_version`) |
| Evidence records, provenance class | — | ✔ |
| Holder binding, consent, credential validity, decisions | — | ✔ |
| Biometric template storage | **Never** | ✔ (encrypted, institution-scoped) |
| Gallery or 1:N search | **Never** in uKYC mode | **Never** |
