# Phase 2 — Requirements and Architecture

> **PLANNING. Implementation is locked until Gate 1B is accepted.** See [`README.md`](README.md).

Each requirement below says what it is, why it is Phase 2 rather than Phase 1 or Phase 6, what it
touches, and the decision it needs before it can be built. **Open decisions are marked `OD-2x` and must
be answered before the epic that depends on them, not all up front** — the same rule Phase 1 used.

---

## P2.1 Key custody in OpenBao Transit

**What.** Replace the local keyring (`keyprovider.LocalKeyringProvider`, a directory of files under
`SECRETS_PATH`) with OpenBao Transit as the `KeyProvider` implementation, for KEKs and for the signing
agents' private keys.

**Why now.** The `KeyProvider` interface was designed in Phase 1A for exactly this swap (ADR-010), and
Phase 1's own trust statement admits the platform's custody is the weakest link in a single
deployment. Nothing above the interface should need to change — which is the claim to test.

**Touches.** `internal/crypto/keyprovider`, `cmd/signing-agent`, the compose stack, CI.

**Must hold afterwards.**
- Private key material never leaves OpenBao: signing is a Transit operation, not a key fetch. This is
  the point — a signing agent that *fetches* a key has gained nothing over a file.
- The purpose-of-use table and the unwrap audit (`custody.UnwrapAudit`) still record every operation,
  so TH-20's detectability survives the move.
- A development path that needs no OpenBao still exists, because the test suite must run on a laptop.
  The local keyring becomes dev-only, refused outside `ENV=dev` the way stand-ins are.

**OD-23.** Does each institution get its own OpenBao namespace/mount, or one mount with per-institution
key paths and policies? Namespaces are the stronger separation and the heavier operation. *Needed
before P2.1 starts.*

---

## P2.2 HPKE push delivery

**What.** Deliver a claim package *to* a relying institution's registered encryption key, using HPKE
(RFC 9180) via `cloudflare/circl`, instead of the relier pulling and the platform re-sealing under the
relier's KEK.

**Why now.** Phase 1 deliberately shipped pull-only materialisation and wrote the HPKE paragraph as
contract only (§44.2). The reason was honest: HPKE needs a registered `hpke_encryption` key per
institution, which needs the trust registry — which Phase 1B now has, with the purpose already reserved
in the key-purpose table.

**Touches.** `internal/crypto` (new `hpke` package), `domain/transfer/deliver.go`, the registry's key
purposes, the delivery state machine (§30.15 gains push states, which §44.2 deferred).

**Must hold afterwards.**
- The relier verifies the package itself, as it verifies a credential: HPKE protects it in transit and
  proves nothing about who issued it.
- A push that fails is retried with backoff and dead-lettered, and a dead-lettered delivery is still
  retrievable by pull. Push is an optimisation, never the only path.
- The claims are still sealed into the relier's own custody on arrival (C6), so Phase 1's custody
  boundary is unchanged.

---

## P2.3 Webhook security

**What.** Outbound webhooks for notices, change notifications and delivery availability: signed, with a
timestamp and a nonce, replay-prevented, retried with backoff, dead-lettered.

**Why now.** Phase 1 made every notice a *pull* (`GET /api/v1/notices`, `GET /api/v1/change-notifications`)
and said plainly that webhooks were Phase 2. A relier that must poll to learn its customer's identity
changed is a relier that learns late.

**Touches.** A new `internal/webhook` package, the outbox (webhooks are outbox consumers, not a second
delivery mechanism), tenant configuration.

**Must hold afterwards.**
- A webhook carries **no personal data and no reason code** — only "you have something to collect",
  the same discipline the notice rows already follow. A signed envelope that leaks what a notice does
  not would undo §8.4.
- Signature over a canonical body with a timestamp and nonce; the receiver can detect replay without
  keeping state forever.
- Delivery failure never blocks the state change that caused it: the outbox already guarantees this,
  and the webhook consumer must not become a reason a transition rolls back.

**OD-24.** Is webhook signing done by the platform's existing `presentation_binding` key, or a new
`webhook_signing` purpose? A new purpose is cleaner and means another key to rotate. *Needed before
P2.3.*

---

## P2.4 WebAuthn holder binding (device keys)

**What.** A holder registers a device key (passkey) and later proves possession of it, using
`go-webauthn` — never hand-rolled. The presentation receipt is then bound to the holder's own key
rather than signed by the platform on their behalf.

**Why now.** This is the single change that most improves Phase 1's trust statement. Phase 1B's
`01` says the platform signs the presentation binding and that a holder device key replaces it in
Phase 2; TH-06 and TH-20 both name it. ADR-020 reserved `DEVICE_KEY` as a binding method from the start.

**Touches.** `internal/holderchannel`, a new `internal/webauthn` adapter, `domain/transfer/presentation.go`,
the credential's `holder_binding` method, `06`'s key purposes.

**Must hold afterwards.**
- `ISSUER_ENROLLED_FACE_1TO1` and `DEVICE_KEY` coexist: a holder with no device still presents by
  biometric, and the credential records which method was used. Removing the biometric path would strand
  every holder without a passkey.
- A device key is bound to the holder, not to a relier, and is not a correlator across reliers.
- Losing a device is recoverable without the platform being able to impersonate the holder.

**OD-25.** Does a device key *replace* the holder's biometric check when present, or add to it? Replacing
is the stronger privacy answer (no biometric capture at all for a returning holder); adding is the
stronger assurance answer. The answer changes §18.2's outcome matrix. *Needed before P2.4.*

---

## P2.5 Step-up flow

**What.** A `STEP_UP_REQUIRED` decision outcome, an additional-evidence submission path, and a decision
history that keeps the initial score, the step-up and the final score all visible.

**Why now.** Phase 1's policy has three outcomes (`VERIFIED`, `REVIEW`, `REJECTED`) and a session that
needs more evidence goes to a human. Step-up is the automated middle: ask the customer for one more
thing rather than queueing them for review.

**Touches.** `domain/policy` (a fourth outcome), `domain/onboarding` (the orchestrator gains a waiting
state), `10 §30.4` and `§30.17`, the API.

**Must hold afterwards.**
- The decision history is append-only, as it already is: a step-up supersedes, it does not edit. The
  initial score stays readable, which is what makes "why was this person asked for more?" answerable.
- A hard-gate failure can never become `STEP_UP_REQUIRED`: a failed source signature is not something
  more evidence fixes.
- Phase 1's re-score guard (and the engine-fault exception added in Sprint 1.9) extends to step-up
  without letting a reviewer re-roll a score.

---

## P2.6 Policy engine v2

**What.** Signal-precedence rules for conflicting signals, configurable rather than hard-coded; weight
validation (non-negative, finite, sum-to-one where required, unknown feature ids rejected).

**Why now.** Phase 1's `Decide` is a pure function with a fixed rule order (R1…R6) and
`score-stub-v0` has no weights to validate. Both become real the moment scoring does — which is Phase 3
— so Phase 2 builds the *validation and precedence machinery* ahead of the model, not the model.

**Touches.** `domain/policy`, the policy JSON Schema, `09`.

**Must hold afterwards.**
- A policy that fails validation is refused **at load**, and the gateway does not start on it. A
  policy that can be loaded but is wrong is worse than one that is rejected.
- Precedence is frozen per session with the rest of the policy, so a session's outcome never depends on
  when the question was asked.

---

## P2.7 Observability

**What.** OpenTelemetry tracing with `trace_id` / `session_id` / `tenant_id` propagated end to end, and
the Grafana stack (Tempo, Loki, Prometheus) in compose.

**Why now.** The audit chain already answers "what happened"; tracing answers "why was it slow" and
"where did this request go". Phase 1 deliberately has neither, and R-19 records that performance is
unmeasured.

**Touches.** `internal/logging` (trace ids into the structured log line), every HTTP boundary and worker,
compose.

**Must hold afterwards.**
- **The PII boundary is not weakened by instrumentation.** A span attribute is a log line by another
  name: the allowlist applies to spans, and the captured-log scan must grow to cover exported spans.
  This is the one real risk in this epic.
- A trace crossing the gateway, an agent and the registry keeps one trace id, so a signing request can
  be followed across processes.

---

## P2.8 Property-based tests for scoring

**What.** Properties rather than examples: no NaN or infinity reaches a score, a hard reject can never
yield `VERIFIED`, irrelevant evidence does not move a score, penalties respect their caps.

**Why now.** `score-stub-v0` is deterministic and these properties are cheap to state against it, so
they are in place *before* a real model arrives in Phase 3 and makes them hard to add.

**Touches.** `domain/scoring`, `domain/policy`.

---

## P2.9 Phase 1B's debts

These are carried from Gate 1B's record and the risk register, and are the reason Phase 2 is not only
the roadmap's ten bullets.

| Item | Source | What it needs |
|---|---|---|
| Evidence invalidation and its review task | **R-24**, Flow F trigger 3 | An operation that invalidates a finding, and a review task that reaches the reliances whose basis consumed it. `reliance_link_basis` already names every evidence id |
| Minimal disclosure demonstrated end to end | **R-23** | Either extend the signed-document stand-in to carry a name and date of birth (then ask for a strict subset), or accept unit-test evidence. **OD-26: the product owner's call**, and it may belong in Phase 4 with the mock ecosystem |
| Retention configuration | §41.7, §44.2 | `retain_rejected` and `retention_period` as real policy keys, and a scheduler that reads them. The mechanism exists; the schedule does not |
| Epoch KEKs | **R-18**, TH-17 | Crypto-shredding is incomplete while backups and WAL hold wrapped DEKs |
| Institution-held signing approval | **R-21**, TH-14, OD-17 | A signing request the institution did not approve is refused, not reconciled afterwards |
| Rotation-delay enforcement and governance quorum | §44.2, TH-16 | Fields are modelled; enforcement is not |
| Abusive-revocation detection | TH-19 | An issuer revoking at scale is currently indistinguishable from an issuer doing its job |
| Reviewer read quotas | TH-21 | A reviewer's reads are purpose-bound and audited, and unbounded |
| Split the test suite | Sprint 1.9 retrospective | `verify.sh` has passed ten minutes; a batch needs a check that runs in under a minute |
| `govulncheck`, Trivy/Grype in CI | Tech stack §45 | Scheduled for Phase 2 by the stack document |

---

## Sequencing

The dependencies are mostly one-way:

```
P2.1 OpenBao custody ──┬──> P2.2 HPKE push delivery
                       └──> P2.9 epoch KEKs, institution-held approval
P2.3 Webhooks ─────────────> (needs nothing new)
P2.4 WebAuthn ─────────────> changes §18.2, so after P2.5 is not required but after OD-25 is
P2.5 Step-up ──────────────> P2.6 policy v2 (precedence matters once there are four outcomes)
P2.7 Observability ────────> touches everything, so early enough to instrument as things change
P2.8 Properties ───────────> any time; cheapest before Phase 3
```

A reasonable first sprint is **P2.7 + P2.8 + the test-suite split**: all three touch everything lightly,
none needs an open decision answered, and the tracing lands before the epics that would otherwise have
to be instrumented twice. That is a proposal, not a decision — the sprint plan is written when the gate
is accepted.
