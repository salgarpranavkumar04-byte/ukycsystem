# Target Architecture — Institution-Held Custody

> **Status: ACCEPTED as Phase 2B (2026-10-08)** — see [`docs/phase-2b/`](../phase-2b/README.md). Written 2026-10-08 against
> `feature/phase-2-sprint-2.1-hardening` at `9f1a828`. No code has been changed for it.

The product owner's new direction: institutions hold their customers' KYC data, documents, short
videos and credentials; uKYC becomes the identity/trust network layer — an identity anchor,
cryptographic commitments, identity resolution, consent/authorization and provenance — and there is
no holder or wallet application. Reuse is institution-driven, and a relying institution accepts it only
after verifying the government/source signature, the original verifying institution's signature, and
the uKYC anchor.

| File | What it is |
|---|---|
| [01-audit.md](01-audit.md) | Read-only audit: what the current code actually stores, where, and who controls it, against the target |
| [02-migration-plan.md](02-migration-plan.md) | The engineering plan from the current hosted-custody model to the target, step by step, without touching the trust registry |

## Before any of this is built

1. **Gate 2 is accepted** (`docs/phase-status.md`, "Phase 2 — Gate 2 readiness").
2. **The roadmap is amended.** Under the phase rule (`CLAUDE.md`), this plan pulls Phase 4 work (mock
   institutions) and Phase 5 work (identity resolution, cross-institution reuse) ahead of Phase 3. That
   needs the product owner's explicit re-sequencing and ADRs — at least: institution-held custody,
   identity anchor and resolution, institution-mediated reuse (holder removal), and source-signature
   verifiability. This is open decision **OD-1** in the plan.
3. **The open decisions OD-2 … OD-14** in the plan are answered or explicitly deferred.

## What carries over

Measured on the tree above: 60,063 lines of non-test Go. Roughly two thirds is untouched or only
extended by this plan (the kernel, crypto, signing agents, trust registry, verifier, policy, scoring,
audit, authorization, webhooks, retention, key custody). About a fifth is reworked in where it stores
things rather than what it decides (OVD intake, identity blocks, credential issuance, KYC change,
reuse onboarding). About a seventh — the holder channel, device keys, biometric references — is frozen
for legacy records, not deleted, and parts of it (capture challenges, HPKE delivery, presentation
receipts, authorizations) are reused by the new reuse flow.
