# Phase 2 — Backlog

> **PLANNING. Implementation is locked until Gate 1B is accepted.** See [`README.md`](README.md).

Nine epics, 28 features. Stories are written per epic when its sprint is planned, as Phase 1 did — a
story written six weeks before it is built is a story written twice.

Sizes are relative: **S** a day or two, **M** a few days, **L** a week or more, **XL** a sprint of its
own.

| Epic | Features | Depends on | Size | Open decision |
|---|---|---|---|---|
| **P2.1** Key custody in OpenBao | Transit `KeyProvider`; signing agents sign *in* OpenBao; per-institution policies; dev-only local keyring refused outside dev; migration of existing keyrings; compose and CI | Gate 1B | **XL** | OD-23 (namespace or paths) |
| **P2.2** HPKE push delivery | `internal/crypto/hpke` over CIRCL; `hpke_encryption` key registration; push delivery states (§30.15); retry, backoff, dead-letter; pull still works | P2.1 | **L** | — |
| **P2.3** Webhook security | `internal/webhook`; signed canonical envelope with timestamp and nonce; replay window; retry and dead-letter; tenant registration and rotation; **no personal data or reason code in the payload** | Gate 1B | **L** | OD-24 (signing key purpose) |
| **P2.4** WebAuthn holder binding | `internal/webauthn` over `go-webauthn`; device registration in the holder channel; `DEVICE_KEY` binding method; receipt bound to the holder's key; recovery without platform impersonation; biometric path retained | Gate 1B | **XL** | OD-25 (replace or add to the biometric check) |
| **P2.5** Step-up flow | `STEP_UP_REQUIRED` outcome; the orchestrator's waiting state; additional-evidence submission; decision history across the step-up; hard gates excluded | Gate 1B | **L** | — |
| **P2.6** Policy engine v2 | Configurable signal precedence; weight validation at load; unknown feature ids refused; schema and conformance | P2.5 | **M** | — |
| **P2.7** Observability | OpenTelemetry tracing; one trace id across gateway, agents and registry; **the PII allowlist extended to span attributes, and the captured-log scan extended to exported spans**; Grafana stack in compose | Gate 1B | **L** | — |
| **P2.8** Property-based tests for scoring | No NaN or infinity; hard reject never `VERIFIED`; irrelevant evidence does not move a score; penalty caps respected | Gate 1B | **M** | — |
| **P2.9** Phase 1B's debts | Evidence invalidation and its review task (R-24); retention configuration and scheduler; epoch KEKs (R-18); institution-held signing approval (R-21/OD-17); rotation-delay and quorum enforcement; abusive-revocation detection (TH-19); reviewer read quotas (TH-21); test-suite split; `govulncheck` and image scanning in CI; minimal disclosure (R-23, **OD-26**) | Various | **XL** | OD-26 (extend the stand-in, or accept unit-test evidence) |

## Gate 2 checklist (draft)

Derived from the roadmap's exit criteria plus what Phase 1B left open. It will be revised when the
sprints are planned; it is here so the epics are built toward something.

- [ ] A tenant registers a webhook and an encryption key, and receives a signed webhook carrying no
      personal data, with replay refused.
- [ ] A document package is delivered by HPKE push to the relier's registered key, verified by the
      relier itself, retried on failure and still collectable by pull.
- [ ] A session completes `STEP_UP_REQUIRED → VERIFIED`, with the initial score, the step-up and the
      final score all readable afterwards.
- [ ] Institution keys live in OpenBao Transit; **no private key material leaves it**; the unwrap audit
      and purpose-of-use records are unchanged; the local keyring refuses to run outside dev.
- [ ] A holder registers a device key and a later presentation is bound to it rather than signed by the
      platform; a holder without a device still presents.
- [ ] A signing request the institution did not approve is **refused**, not reconciled afterwards.
- [ ] Tracing crosses the gateway, an agent and the registry under one trace id — **with zero PII in
      logs or spans**, enforced by the same scans.
- [ ] Scoring properties green; a policy that fails validation refuses to load.
- [ ] Threat model re-walked: TH-14, TH-16, TH-17, TH-19, TH-20 and TH-21 move from partial toward
      implemented, and every row still names its phase.
- [ ] `verify.sh` green, all drills green, and a per-batch check that runs in under a minute.
- [ ] Documentation updated to as-built; R-18, R-21, R-23 and R-24 closed or re-recorded with reasons.
- [ ] Explicit acceptance by the product owner.
