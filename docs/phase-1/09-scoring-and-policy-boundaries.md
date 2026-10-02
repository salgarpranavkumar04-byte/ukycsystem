# uKYC Phase 1 — Scoring and Policy Boundaries

> **Status:** Accepted 2026-09-16 — implementation baseline; Phase 1A. See [README](README.md).
> Related: [ADR-014](adr/ADR-014-scoring-engine-deferred-design.md), [ADR-016](adr/ADR-016-no-implicit-global-score.md).

**Product owner decision (Master Prompt):** do not design the mathematical scoring engine now. Phase 1
defines its **position, contracts, versioning, error semantics and hard-gate interface**, plus a
deterministic, clearly labelled stub. The real engine can then replace the stub without changing the
domain model.

**Reconciliation with the roadmap.** The committed roadmap's Phase 1 exit criterion names "deterministic
score-v1" with weights. [ADR-001](adr/ADR-001-advanced-phase-1-core.md) proposes amending it to
"reproducible, auditable decision with reason codes through the scoring contract (`score-stub-v0`) and
hard gates". The `ScoreResult` shape and the determinism test are kept, so the amendment is a narrowing,
not a deletion.

## 27. Scoring Boundary

### 27.1 Position

```mermaid
flowchart LR
  EV[Evidence] --> SIG[Signals<br/>normalised] --> FEAT[Features<br/>feature_schema_version]
  EV --> HG[Hard gates<br/>policy engine]
  HG -- any FAIL --> DEC1[Decision REJECTED<br/>ScoreResult NOT_SCORED]
  HG -- no FAIL --> SE["ScoringEngine<br/>(score-stub-v0 now;<br/>designed at scoring implementation)"]
  FEAT --> SE
  SE --> SR[ScoreResult] --> PE[Policy engine] --> DEC2[Decision]
```

- Hard gates are evaluated **by the policy engine, before and outside** scoring. The scoring engine is
  never asked to "penalise" a failed security assertion. It is not invoked at all when a gate fails.
- Scoring is per session and per institution. It never consumes another institution's score
  ([ADR-016](adr/ADR-016-no-implicit-global-score.md)).
- Transfer sessions do **not** invoke scoring in Phase 1: pre-disclosure acceptance is policy over
  assertions ([§28.4](#284-decision-rules-v1)). Bank B's reuse onboarding session may invoke its own scoring.

### 27.2 Deferred to Scoring Implementation

Not designed in this package:

- feature definitions and weights
- normalisation and calibration
- bounded adjustments and clamping rules beyond the output range
- tier boundaries
- conflicting-signal precedence
- property-based invariants specific to the algorithm
- reason-code semantics beyond the contract

The roadmap's score-evolution table (`score-v1`, `v2`, `v3`) remains the intended trajectory once design
begins.

### 27.3 Input Contract — `ScoringInput v1`

```json
{
  "schema": "ukyc.scoring-input.v1",
  "session_id": "vs_01J…",
  "institution_id": "inst_01HBANKA",
  "session_type": "ONBOARDING_FULL",
  "feature_schema_version": "features-v0",
  "requested_model_version": "score-stub-v0",
  "features": [
    { "name": "document_authenticity", "value_ppm": 1000000, "confidence_ppm": 1000000, "source_evidence_ids": ["ev_…"], "provider_class": "STAND_IN" },
    { "name": "liveness_assurance", "value_ppm": 1000000, "confidence_ppm": 650000, "source_evidence_ids": ["ev_…"], "provider_class": "STAND_IN" },
    { "name": "identity_assurance", "value_ppm": 1000000, "confidence_ppm": 800000, "source_evidence_ids": ["ev_…"], "provider_class": "STAND_IN" }
  ],
  "evidence_results": { "DOCUMENT_SOURCE_SIGNATURE": "PASS", "LIVENESS": "PASS", "IDENTITY_MATCH": "PASS", "SANCTIONS_SCREENING": "UNKNOWN" },
  "hard_gates_all_passed": true
}
```

| Validation rule | On violation |
|---|---|
| Schema valid; `feature_schema_version` known to the engine | `ERRORED(INPUT_SCHEMA_INVALID)` |
| Every feature name is declared in `feature_schema_version` | `ERRORED(UNKNOWN_FEATURE)` |
| Values are integers in [0, 1 000 000] (no floats, NaN or ±Inf are representable) | `ERRORED(INPUT_OUT_OF_RANGE)` |
| Required features present | `ERRORED(MISSING_FEATURE)`; **never** default to 0 |
| `hard_gates_all_passed == true` | `ERRORED(GATES_NOT_PASSED)` (a caller bug) |

**Which features are required depends on the session type** (as built, Sprint 1.7). `features-v0` requires
`document_authenticity`, `liveness_assurance` and `identity_assurance` of an `ONBOARDING_FULL` session, and
`reuse_intake` — derived from the `CREDENTIAL_REUSE` evidence — of an `ONBOARDING_REUSE` one. A reuse
session verified no document and saw no capture of its own, so requiring those of it would make every
reuse `ERRORED(MISSING_FEATURE)`, which reads as a scoring fault rather than as the different question it
is. The schema version does not change with the session type: one schema, one required set per type.

### 27.4 Output Contract — `ScoreResult v1`

Supersedes the Phase 0 placeholder shape (`base_score`, `adjustment`, `final_score`, `tier`) with
compatible, versioned fields ([12 §34](12-api-contract.md#34-api-contract)).

| Field | Type | Notes |
|---|---|---|
| `score_result_id` (`scr_`) | id | — |
| `session_id` | id | — |
| `status` | `GENERATED` \| `NOT_SCORED` \| `ERRORED` | `NOT_SCORED` when a hard gate failed; `ERRORED` on contract violation or engine failure |
| `score` | integer [0, 1000] or absent | Present only when `GENERATED` |
| `score_components` | object or absent | Engine-defined breakdown; retained from Phase 0 `base_score`, `adjustment` |
| `tier` | string or absent | Engine-defined |
| `decision_candidate` | `VERIFIED` \| `MANUAL_REVIEW` \| `REJECTED` \| absent | **Advisory only**; policy decides |
| `model_version` | string | e.g. `score-stub-v0` |
| `scoring_config_version` | string | Weights / config version (none for stub) |
| `feature_schema_version` | string | — |
| `input_hash` | base64url | `HMAC-SHA-256(scoring_audit_key, JCS(ScoringInput))`, keyed so low-entropy inputs cannot be recovered. It is also the natural key a result is deduplicated on — with one exception, an engine fault, which is not a statement about the input at all: see [`10 §30.18`](10-state-machines.md#3018-scoreresult) |
| `reason_codes[]` | string[] | — |
| `engine_build_digest` | string | Binary or build hash |
| `generated_at` | timestamp | PostgreSQL `now()` |

**Immutability.** ScoreResults are append-only. Re-scoring after manual-review evidence produces a new
row with `supersedes_score_result_id` ([10 §30.18](10-state-machines.md#3018-scoreresult)). Stored
results are never recomputed after a version bump.

### 27.5 Error Semantics

| Situation | ScoreResult | Policy handling |
|---|---|---|
| Hard gate FAIL | `NOT_SCORED` (engine not called) | `REJECTED` with gate reason code |
| Engine contract violation or crash | `ERRORED` | `INSUFFICIENT_EVIDENCE` → `MANUAL_REVIEW`; alert |
| Engine timeout | `ERRORED(TIMEOUT)` after retry cap | Same |
| Unknown `requested_model_version` | `ERRORED(MODEL_VERSION_UNAVAILABLE)` | Same; config alert |

There is never a default score.

### 27.6 Interface and Integration Point

```go
type ScoringEngine interface {
    ModelVersion() string
    FeatureSchemaVersion() string
    // Score must be a pure, deterministic function of input (no clock, no randomness,
    // no I/O). The caller persists the result.
    Score(ctx context.Context, in ScoringInput) (ScoreResult, error)
}
```

The orchestrator calls it only from `SCORING` ([10 §30.4](10-state-machines.md#304-verification-session)).
The engine implementation is selected by the policy configuration's `scoring.model_version`.
Replacing the stub with a real engine means registering a new implementation and bumping
`policy_version`. No schema, FSM or API change is required.

### 27.7 `score-stub-v0` (Phase 1 Stand-In)

```go
// PHASE1 STAND-IN — replaced when the scoring engine is designed. Do not add
// weights, calibration or scenario logic here.
```

| Aspect | Behaviour |
|---|---|
| Score | `floor(1000 × passed_feature_count / total_feature_count)`, where a feature counts as passed if `value_ppm == 1 000 000`. Deterministic, bounded, **not a risk measure**. |
| Tier | Always `"STUB"` |
| `decision_candidate` | Always absent |
| Reason codes | `["STUB_ENGINE"]` |
| `scoring_config_version` | `"none"` |
| Policy use | Policy v1 sets `scoring.use_score = false`: decisions come from gates and evidence completeness only |

Its purpose is to exercise the contract, persistence, versioning, determinism, bounds and audit end to
end without pretending to be a model.

### 27.8 Contract Tests

| Test | Assertion |
|---|---|
| Determinism | Identical `ScoringInput` → byte-identical `ScoreResult` (excluding id / timestamp) across 1000 runs and process restarts |
| Bounds | `0 ≤ score ≤ 1000` for generated inputs (property test with `pgregory.net/rapid`) |
| Schema validation | Every invalid input class in §27.3 yields the specific `ERRORED` reason |
| No-call on gate failure | Engine spy not invoked when any gate FAILs |
| Version metadata | `model_version`, `feature_schema_version`, `input_hash` persisted and returned in the audit record |
| Historical stability | Stored ScoreResult unchanged after registering a new engine version |
| Cannot override gates | Property: for any input with a failed gate, `Decision.outcome == REJECTED` regardless of any mocked score (policy test) |

## 28. Policy Boundary

### 28.1 Role

The policy engine interprets **hard-gate results, evidence completeness and (optionally) a ScoreResult**
under an **institution- and purpose-specific, versioned configuration**, producing a `Decision`. It does
not call providers, does not compute features, and does not mutate evidence.

```go
type PolicyEngine interface {
    RequiredChecks(sessionType, subtype string) (CheckPlan, error)
    EvaluateGates(in GateInput) (GateResults, error)
    Decide(in DecisionInput) (Decision, error) // pure; no I/O
    PolicyVersion() string
}
```

### 28.2 Hard-Gate Catalogue

FAIL → `REJECTED` (onboarding) or the listed transfer terminal. UNKNOWN →
`INSUFFICIENT_EVIDENCE`, handled per [§28.4](#284-decision-rules-v1). Gates can never be overridden by
score, manual weight, or configuration. They can be *added* by policy, never removed below this
catalogue for their context.

| Gate | Context | Condition for PASS | FAIL outcome / reason |
|---|---|---|---|
| `HG-DOC-SIG` | Onboarding | `DOCUMENT_SOURCE_SIGNATURE = PASS` for each identity OVD | `REJECTED` / `DOC_SIG_INVALID`, `DOC_ISSUER_UNTRUSTED` |
| `HG-DOC-INT` | Onboarding | `DOCUMENT_INTEGRITY = PASS` | `REJECTED` / `DOC_INTEGRITY_FAILED` |
| `HG-DOC-EXP` | Onboarding | `DOCUMENT_EXPIRY = PASS` | `REJECTED` / `DOC_EXPIRED` |
| `HG-LIVE-INIT` | Onboarding | `LIVENESS(INITIAL_KYC) = PASS` | `REJECTED` / `LIVENESS_FAILED` |
| `HG-IDMATCH` | Onboarding | `IDENTITY_MATCH = PASS` | `REJECTED` / `IDENTITY_MISMATCH` |
| `HG-CAPTURE` | Onboarding + transfer | Capture integrity: challenge observed (or dev flag), `single_face_throughout`, `same_frames_as_liveness` | `REJECTED` / `LIVENESS_FAILED` or `HOLDER_MISMATCH` terminal / `CAPTURE_INTEGRITY` |
| `HG-PROV` | All | Every gate-satisfying evidence has a `provider_class` permitted for `ENV` ([03 §13.6](03-verification-ovd-evidence.md#136-provider-class-rules)) | `REJECTED` / `PROVIDER_CLASS_NOT_PERMITTED` |
| `HG-FRESH` | All | All gate evidence within `valid_until` at decision time | `UNKNOWN` → re-collect / `EVIDENCE_STALE` |
| `HG-REUSE-INTAKE` | Reuse onboarding | `CREDENTIAL_REUSE = PASS` (receipts valid, presentation receipt audience = self, commitments match disclosed claims, purpose matches) | `REJECTED` / `REUSE_INTAKE_FAILED` |
| `HG-CRED-AUTH` | Transfer | Authenticity `VALID` (`SUSPECT` → FAIL unless RP policy explicitly allows, which Phase 1 does not) | `CREDENTIAL_SIGNATURE_INVALID` / `CREDENTIAL_INVALID(KEY_COMPROMISE_WINDOW)` |
| `HG-CRED-VALID` | Transfer | Status ACTIVE (fresh list), within validity window, not superseded | `CREDENTIAL_REVOKED` / `CREDENTIAL_EXPIRED` / `CREDENTIAL_INVALID` |
| `HG-ENV` | Transfer | Credential `environment` == deployment environment | `CREDENTIAL_INVALID(ENVIRONMENT_MISMATCH)` |
| `HG-LIVE-PRES` | Transfer | `LIVENESS(CREDENTIAL_PRESENTATION) = PASS` for the transfer's capture | `LIVENESS_FAILED` |
| `HG-HOLDER` | Transfer | `HOLDER_MATCH = PASS`, same `capture_id` as `HG-LIVE-PRES` | `HOLDER_MISMATCH` |
| `HG-CONSENT` | Transfer | Consent `GRANTED` (authorization) / `CONSUMED` and not `WITHDRAWN` (release), bound to this transfer | `CONSENT_DENIED` / `CONSENT_REVOKED` / `AUTHORIZATION_REVOKED` |
| `HG-ISSUER-TRUST` | Transfer | Issuer `can_issue`, `ACTIVE`, and in the RP policy's accepted issuer set for the purpose | `POLICY_REJECTED(ISSUER_NOT_ACCEPTED)` |
| `HG-ASSURANCE` | Transfer | Overall and requested per-claim assurance ≥ request minimum | `CREDENTIAL_INVALID(ASSURANCE_BELOW_MINIMUM)` |
| `HG-RELIANCE-BASIS` | Transfer | `evidence_basis = DIRECT_VERIFICATION`, unless RP policy allows `RELIANCE` (default: no) | `POLICY_REJECTED(RELIANCE_BASIS_NOT_ACCEPTED)` |

### 28.3 Policy Configuration

Versioned file per institution, loaded at start-up. Every decision records the `policy_version` and the
`policy_digest`, which is the SHA-256 of the file exactly as loaded, so any change to the file,
comments included, is a new digest. Validation has three layers:

1. **JSON Schema** (`internal/domain/policy/policy-v1.schema.json`). It rejects:
   - unknown keys and unknown gate ids
   - unknown check types
   - out-of-range integers
   - an insufficient-evidence or rule outcome of `VERIFIED`
   - `use_score: true`
2. **Strict decode.** It rejects duplicate keys and non-string keys. Non-finite numbers (`.inf`,
   `.nan`) are refused before schema validation.
3. **Semantic checks.** They reject:
   - a policy that removes a catalogued gate, or adds one not evaluated for the session type
   - a gate-backed check that is not required
   - a check listed as both required and optional
   - a rule or attempt cap for a check the policy does not run
   - a policy whose `environment` is not the deployment's

Check names are the evidence catalogue names (§13.3); a check of type `LIVENESS` produces evidence of type
`LIVENESS`. Phase 1A configures `onboarding.initial` only. The issuance, relying-party and reuse sections
arrived with Phase 1B, each as the sprint that needed it; a section the schema does not know is refused.

```yaml
policy_version: policy-v1.0.0
institution_id: 0192f000-0000-7000-8000-00000000a001
environment: dev
onboarding:
  initial:
    gates: [HG-DOC-SIG, HG-DOC-INT, HG-DOC-EXP, HG-LIVE-INIT, HG-IDMATCH, HG-CAPTURE, HG-PROV, HG-FRESH]
    required_checks: [DOCUMENT_SOURCE_SIGNATURE, DOCUMENT_INTEGRITY, DOCUMENT_EXPIRY, LIVENESS, IDENTITY_MATCH]
    optional_checks: [DUPLICATE_CHECK, SANCTIONS_SCREENING]
    attempt_caps: { default: 3, LIVENESS: 5 }
    insufficient_evidence:          # MANUAL_REVIEW or REJECTED only; never VERIFIED
      default: MANUAL_REVIEW
      PROVIDER_UNAVAILABLE: MANUAL_REVIEW
      PROVIDER_TIMEOUT: MANUAL_REVIEW
      LOW_QUALITY: REJECTED
      TRUST_DATA_STALE: MANUAL_REVIEW
    rules:                          # MANUAL_REVIEW or REJECTED only
      duplicate_block_found: MANUAL_REVIEW
      sanctions_hit: MANUAL_REVIEW
      sanctions_unknown: MANUAL_REVIEW
    scoring: { model_version: score-stub-v0, use_score: false }
    manual_review: { sla_hours: 72, four_eyes: true }
```

**Phase 1B additions.**

- **Accepted since Sprint 1.5.** An `issuance` section, which a policy may omit (no section means the
  institution does not issue):

  ```yaml
  issuance:
    issue_credential: true
    portable_claims: [legal_name, date_of_birth, address, nationality]   # committed where the block holds them
    max_credential_age_days: 365                                          # 1–730; bounds valid_until (04 §14.4)
    require_holder_binding: true                                          # no ACTIVE holder reference → no credential
  ```

  - `subject_token`, a stand-in fixture's subject, is a portable claim in dev only.
  - Issuance is direct-verification only. A reliance basis is an unknown key until P1.11.
- **Accepted since Sprint 1.6.** A `relying` section, which a policy may omit — and omitting it accepts
  nothing, rather than everything:

  ```yaml
  relying:
    accepted_issuers:
      ACCOUNT_OPENING: ["*"]                        # "*" is any registered issuer; [] is none
      LOAN_ORIGINATION: [0192f000-…-b001]
    allowed_provider_classes: [UNVALIDATED_MODEL, VALIDATED]   # STAND_IN is refused outside dev
    accept_reliance_basis: false                    # relying on reliance is not reliance on a verification
    max_status_age_minutes: 15                      # bounds the re-check at authorization (04 §15.7)
  ```

  - A purpose the section does not mention accepts no issuer: adding a purpose is a deliberate act.
  - Per-claim assurance minimums stay with the request (`min_assurance`), which validation already
    enforces (HG-ASSURANCE); the policy's own per-purpose minimums arrive with reuse onboarding.
- **Accepted since Sprint 1.7.** A `reuse_onboarding` section, which a policy may omit — and omitting it
  means the institution does not onboard by reuse at all, rather than onboarding on anything:

  ```yaml
  reuse_onboarding:
    purposes: [ACCOUNT_OPENING, LOAN_ORIGINATION]   # a purpose not named here is not onboarded for
    claims:                                         # the check plan for an ONBOARDING_REUSE/CLAIMS session
      gates: [HG-REUSE-INTAKE, HG-PROV, HG-FRESH]
      required_checks: [CREDENTIAL_REUSE]
      optional_checks: [SANCTIONS_SCREENING]        # whatever the relier requires on its own account
      attempt_caps: { default: 3 }
      insufficient_evidence: { default: MANUAL_REVIEW, TRUST_DATA_STALE: MANUAL_REVIEW }
      rules: { sanctions_hit: MANUAL_REVIEW }
      scoring: { model_version: score-stub-v0, use_score: false }
      manual_review: { sla_hours: 72, four_eyes: true }
  ```

  - The purposes are the section's, not a context's: what an institution will rely for does not change
    with the subtype of the session it relies in.
  - `link_only` is an unknown key until link creation.

### 28.4 Decision Rules v1

**Onboarding (`ONBOARDING_FULL`, `ONBOARDING_REUSE`)**, evaluated in order:

| # | Condition | Outcome | Reason codes |
|---|---|---|---|
| 1 | Any hard gate FAIL | `REJECTED` (ScoreResult `NOT_SCORED`) | Gate reasons |
| 2 | Any required evidence UNKNOWN or missing | Per `insufficient_evidence` map (default `MANUAL_REVIEW`) | `INSUFFICIENT_EVIDENCE` + UNKNOWN reason |
| 3 | ScoreResult `ERRORED` | `MANUAL_REVIEW` | `SCORING_ERRORED` |
| 4 | Any `rules` condition true | Rule outcome | Rule reason |
| 5 | `use_score = true` and score below configured threshold | Configured outcome | `SCORE_BELOW_THRESHOLD` (disabled in v1) |
| 6 | Otherwise | `VERIFIED` | — |

**Combining.** Where several reasons or rules apply, the strictest outcome wins
(`REJECTED` > `MANUAL_REVIEW` > `VERIFIED`), whatever order they arrive in. An insufficient-evidence
reason with no entry of its own takes `default`. Row 4 also covers a `FAIL` that no gate evaluated and no
configured rule reads, for example a failed signature on a supporting document. That outcome is
`MANUAL_REVIEW` with `UNHANDLED_EVIDENCE_FAILURE`: a failure is never read as a pass because nothing
mentioned it.

**Transfer pre-disclosure acceptance** (assertion E; no scoring):

| # | Condition | Transfer transition |
|---|---|---|
| 1 | `HG-ISSUER-TRUST` or `HG-RELIANCE-BASIS` FAIL | `HOLDER_VERIFIED → POLICY_REJECTED` |
| 2 | Credential provenance contains a `provider_class` not in `allowed_provider_classes` | `POLICY_REJECTED(PROVENANCE_NOT_ACCEPTED)` |
| 3 | Otherwise | `HOLDER_VERIFIED → PRE_DISCLOSURE_ACCEPTED` |

(`HG-CRED-*`, `HG-LIVE-PRES`, `HG-HOLDER` and `HG-CONSENT` are enforced as transition guards at their own
steps; see [10 §30.14](10-state-machines.md#3014-credential-transfer-session).)

**Manual review resolution:** a reviewer submits `VERIFIED` or `REJECTED` with reason codes and optional
new evidence. A new Decision (`basis=MANUAL_REVIEW`, `supersedes_decision_id`) is written; the session
transitions accordingly. A reviewer **cannot** resolve to `VERIFIED` when a hard gate FAILED (guard).

`STEP_UP_REQUIRED` is deferred to Phase 2 (roadmap).

### 28.5 Decision Record

| Field | Notes |
|---|---|
| `decision_id` (`dec_`), `session_id` \| `transfer_session_id` | — |
| `decision_type` | `ONBOARDING` \| `PRE_DISCLOSURE` \| `MANUAL_REVIEW_RESOLUTION` |
| `outcome` | `VERIFIED` \| `MANUAL_REVIEW` \| `REJECTED` (onboarding); `ACCEPT` \| `REJECT` (pre-disclosure) |
| `reason_codes[]` | — |
| `gate_results` | `{gate_id: PASS \| FAIL \| UNKNOWN}` |
| `score_result_id` | Nullable |
| `rule` | The §28.4 row (`R1_HARD_GATE_FAILED` … `R6_OTHERWISE`) or `REVIEWER_RESOLUTION` |
| `policy_version`, `policy_digest` | — |
| `basis` | `AUTOMATED` \| `MANUAL_REVIEW` |
| `decided_by` | Principal (system or reviewer pseudonymous id) |
| `supersedes_decision_id` | For review resolution |
| `decided_at` | PostgreSQL `now()` |

### 28.6 Separation Guarantees

| Guarantee | Enforcement |
|---|---|
| Score cannot override a hard gate | Engine not called on gate FAIL; property test on `Decide` |
| ML thresholds are not policy | `SignalInterpreter` thresholds versioned in core; engine thresholds ignored ([05 §19.3](05-liveness-engine-integration.md#193-required-engine-change-list) E2) |
| No global score | Scoring inputs are one institution's own evidence; the PortableCredential carries no score; Bank B's policy has no field for Bank A's score |
| Policy is pure | `Decide` has no I/O; tested with fixtures |
| Policy changes are visible | Every Decision stores `policy_version` and `policy_digest` |
| Institutions decide independently | Policy files are per institution; Bank B's reuse decision uses Bank B's policy |
