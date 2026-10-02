# uKYC Phase 2 — Core Hardening: Planning Package

> **Status: PLANNING. Phase 2 implementation is LOCKED until Gate 1B is accepted.**
>
> Phase 1B is built and its gate evidence is complete ([`gate-1b-record.md`](../phase-1/gate-1b-record.md)),
> but the phase-gate rule in `CLAUDE.md` requires the product owner's **explicit acceptance**, and that
> is outstanding. Nothing in this package may be implemented before then.
>
> Planning ahead of a gate follows the precedent set in this repository: the whole Phase 1 package was
> written while Phase 0's gate was still open, as a draft with a status banner, and was implemented only
> after ADR-001 and the gate were accepted on 2026-09-16.

## Why this phase exists

Phase 2 is the part of "production-grade" that is **pure engineering discipline** — it needs no machine
learning and no second institution. Everything in it could be built today; none of it was, because
Phase 1's job was to prove the product's proposition and Phase 2's job is to make that proposition
survive contact with operations.

It is also where Phase 1's honest debts come due. Phase 1B's gate record and risk register name
fourteen partial controls and four open items, and most of them are Phase 2's: the platform is trusted
for presentation binding (a holder device key removes that), key custody is a directory of files
(OpenBao Transit replaces it), crypto-shredding is incomplete while backups hold wrapped DEKs (epoch
KEKs fix it), and a signing-oracle is detected rather than prevented (institution-held approval fixes
it).

## What Phase 1 already delivered that the roadmap listed here

The roadmap was written before Phase 1 grew to the advanced core (ADR-001), so four Phase 2 bullets are
already done and must not be rebuilt:

| Roadmap bullet | Status after Phase 1B |
|---|---|
| Secrets out of code, Docker and logs | **Done.** Keys live only in keyring files under `SECRETS_PATH`; `scripts/scan-secrets.py` runs in CI and `verify.sh` over every tracked file, with a self-test. Phase 2's remaining half is the *real secret manager*, not the hygiene |
| Structured logs with a PII-scrubbing layer enforced at the boundary | **Done.** `internal/logging` is an allowlist boundary; `scripts/lint-pii.py` polices log calls and a captured-log scan runs the assembled gateway at debug level and fails on PII-shaped values (TH-42) |
| Rate limiting at the gateway | **Done** for the flows where it protects correctness (code redemption, per-tenant limits, the lineage throttle). Capacity-level protection is Phase 6 (R-19) |
| AES envelope encryption at rest | **Done in Phase 1A** by the roadmap's own amendment. Phase 2 adds *push delivery* and moves *custody* |
| Threat model v1 mapped to controls that exist | **Done** at Gate 1B: all 45 rows walked against the code in [`14 §40.4`](../phase-1/14-threat-and-privacy-model.md), 31 implemented and 14 partial, with a test that keeps them marked |

What remains is listed in [`requirements-architecture.md`](requirements-architecture.md) and broken down
in [`backlog.md`](backlog.md).

## Exit criteria (from the roadmap, unchanged)

> A tenant can register a webhook and an encryption key, complete a `STEP_UP_REQUIRED → VERIFIED` flow,
> and receive a correctly encrypted and signed document — with tracing and audit end to end, and zero
> PII in logs.

Read with Phase 1B's additions, the gate will also ask: a holder's device key binds the presentation
rather than the platform's signature; an institution's keys are held in OpenBao Transit rather than a
file; a signing request the institution did not approve is *refused* rather than reconciled afterwards.

## Reading order

1. This file — status, what is already done, what is not.
2. [`requirements-architecture.md`](requirements-architecture.md) — the work, with the decisions it needs.
3. [`backlog.md`](backlog.md) — epics, features, stories, acceptance criteria.
4. `sprint-2.1-plan.md` — written when the gate is accepted and the first sprint is chosen.
