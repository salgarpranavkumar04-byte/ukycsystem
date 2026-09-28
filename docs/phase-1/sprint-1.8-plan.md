# Sprint 1.8 Plan — KYC Change Propagation (P1.14)

_Status: PLANNED (2026-09-29). Phase 1B, fifth sprint. Builds on Sprint 1.7 (reuse onboarding, the
reliance graph and its notice routing), branch `feature/phase-1b-sprint-1.8-change-propagation`, stacked on
the Sprint 1.7 branch until that merges._

**P1.12 (the liveness engine adapter) is deliberately not in this sprint.** The product owner holds the
current engine elsewhere on the development machine and asked to be consulted before anything is
integrated (answered 2026-09-29: start with P1.14, hold liveness). Nothing here touches liveness; the
stand-in provider stays exactly as it is.

## Sprint Goal

A customer's verified information can change after it has been verified, signed and relied upon — and the
change flows to the institutions that relied on it, without rewriting a single record of what was true
before. By the end of the sprint:

- Bank A records a change on its customer's block, re-verifies what the change touches, appends block
  version V2, and issues C2 with `supersedes = C1` and the next `lineage_seq`. V1, C1 and every earlier
  decision are byte-identical afterwards.
- A **non-material** change leaves C1 `ACTIVE` until C2 exists, then `SUPERSEDED`; a **material** one
  revokes C1 as soon as the version is appended.
- The platform — never the issuer — resolves which links the lineage reaches, records every dependent it
  considered with the reason it was or was not eligible, and creates one notification per eligible
  dependent. Bank A learns nothing: no route, event or audit record in its tenant names or counts a
  dependent.
- A relier reads its inbox in sequence order, retrieves the successor where the holder granted a standing
  `UPDATE_DELIVERY` (and is refused where they did not), verifies Bank A's signature and the lineage
  continuity itself, applies the change to its own block, and acknowledges with an outcome and a sequence
  number.
- Sequence numbers decide ordering, never timestamps: a stale acknowledgement never lowers what a
  dependent has applied, and a newer propagation supersedes an unacknowledged older one.
- The acknowledgement window closes on its own, unacknowledged dependents are reported as stale, and a
  late acknowledgement is still accepted.

## Batches

| # | Serves | Batch |
|---|---|---|
| 1 | T-SM (three machines), T-KC-02 (database half) | **Foundations.** The KYC change machine (§D), the propagation machine (§E) and the notification machine (§F) in the conformance suite. Migration: `kyc_changes`, `change_propagations`, `propagation_dependents`, `change_notifications`, `dependent_states`, and `credentials.lineage_seq` + `supersedes_credential_id` with the constraint that a successor's sequence is exactly its predecessor's + 1 |
| 2 | T-KC-16, T-KC-17 | **The issuer's change.** `POST /api/v1/identity-blocks/{block_id}/changes` and its read; validation against the institution's policy; the change-scoped `CDD_REFRESH` session; consuming that session's outcome; the block version; and the three ends — `CHANGE_REJECTED`, `REVERIFICATION_FAILED`, `NO_REISSUANCE_REQUIRED`. One open change per block |
| 3 | T-KC-01, T-KC-02, T-KC-03 | **Re-issuance and the hand-off.** An issuance job per affected lineage carrying `supersedes` and the next sequence; material changes revoking the predecessor at once; non-material ones superseding it in the same unit as the successor; `KYCIdentityChanged` committed with it. History proved immutable: V1, C1 and the earlier decisions byte-identical before and after |
| 4 | T-KC-04, T-KC-09, T-KC-14 | **Impact analysis.** The platform's propagation record, started by `KYCIdentityChanged` and by the status events Sprint 1.7 already routes. Every dependent considered and recorded with its eligibility reason (§G.1); notifications created for the eligible; an older unacknowledged notification for the same lineage and link superseded. The issuer's blindness tested by looking in its tenant and finding nothing |
| 5 | T-KC-05, T-KC-07, T-KC-08, T-KC-10 | **The relier's inbox.** `GET /api/v1/change-notifications` in sequence order, `GET /{id}` (first fetch → `DELIVERED`), and `POST /{id}/acknowledge` with an outcome and a `lineage_seq`. `dependent_states` upserted under the sequence rule, so a stale acknowledgement never lowers what was applied. The notice carries names and never values, intersected with what this relier was disclosed |
| 6 | T-KC-06, T-KC-11, T-KC-13 | **Retrieval and the ends.** The holder's standing `UPDATE_DELIVERY` consent and its authorization; `POST /{id}/retrieve` with every release re-check and the lineage-continuity check; refusal without it. The acknowledgement window: the sweeper expiring notifications and timing out the propagation, the stale report, and a late acknowledgement still accepted. Revocations propagate with no retrieval and cannot be opted out of |
| 7 | T-KC-12, T-KC-15, Gate 1B | **Drill, docs, review.** A committed drill with the real binaries: Bank A changes an address, Bank B is notified, retrieves, verifies and applies; a material change; a relier that never answers. A transfer of C1 in flight when C1 is superseded fails closed. Mutation checks. Docs as built. The pass against the design before the sprint is called done |

## Decisions Recorded Up Front

| Topic | Decision |
|---|---|
| Where the two halves split | The issuer's `kyc_changes` ends at `NEW_CREDENTIAL_ISSUED`; the platform's `change_propagations` starts from the `KYCIdentityChanged` event. The issuer never observes the second half — the same split the reliance router already uses |
| `lineage_ref` in a notice | The relier-scoped handle, not the issuer's lineage id: the same opaque reference the link already holds (§9.2), so two reliers cannot correlate their notices |
| Material change | The predecessor is revoked as soon as the version is appended (OD-21), and the successor is still issued with `supersedes`. Lineage and status are recorded separately, so both stay true |
| Ordering | Sequence numbers decide everything: `change_seq` per block, `lineage_seq` per credential lineage, `propagation_seq` per lineage. Timestamps order nothing |
| Retrieval | Two channels and no third: a standing `UPDATE_DELIVERY` the holder opted into, or a fresh holder presentation. Without either, retrieval is `403 UPDATE_CONSENT_REQUIRED` |
| What a notice may say | Class, sequence numbers, predecessor status, the changed claim *names* intersected with the relier's own disclosed scope, and whether the successor is retrievable. Never a value, never another institution |
| Liveness | Untouched. P1.12 waits for the product owner's engine path |

## Definition of Done (Sprint 1.8)

- [ ] Every batch committed with `verify.sh` green
- [ ] The three machines in the conformance suite, each restated from the design in a test
- [ ] T-KC-01…17 green, and the change drill committed
- [ ] A reviewed pass against the design before the sprint is called done: 18 §B–§J, 02 §7.3 and §8.4,
      04 §14.5, 10 §30.13 and §30.17, 12 §34.2
- [ ] `docs/phase-status.md` and this plan updated as built

## Out of Scope

- The liveness engine adapter and its conformance (P1.12), until the product owner gives the engine's path.
- Webhooks for notifications (Phase 2): the inbox is pulled, as notices are.
- Reliance-based re-issuance and any traversal of the graph (each hop is its own issuer's change, ADR-005).
- The relier's own re-issuance of credentials it issued on the strength of a changed one: by default a
  relier may not issue on reliance at all (04 §14.6).
