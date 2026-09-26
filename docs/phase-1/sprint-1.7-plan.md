# Sprint 1.7 Plan — Reuse Onboarding and the Reliance Graph (P1.11)

_Status: PLANNED (2026-09-26). Phase 1B, fourth sprint. Builds on Sprint 1.6 (the transfer, holder
verification, authorization and delivery), branch `feature/phase-1b-sprint-1.7-reliance`, stacked on the
Sprint 1.6 branch until that merges._

## Sprint Goal

Bank B, having received a delivery, can finish onboarding its customer on it — and the connection that
results is a record Bank B owns, that Bank A cannot see, and that the holder can see and challenge. By
the end of the sprint:

- Bank B starts an `ONBOARDING_REUSE` session from a `DELIVERED` transfer of its own. The platform's
  `CREDENTIAL_REUSE_INTAKE` check verifies what it was given — the issuer's signature and receipt, the
  presentation receipt's audience and nonce, the claims against their commitments, the purpose — and
  records `CREDENTIAL_REUSE` evidence. Bank B's own policy decides, and may add its own checks.
- On `VERIFIED`, in one transaction: Bank B's block becomes `ACTIVE` (or, for `LINK_ONLY`, an existing
  block is referenced), a `reliance_links` row is inserted `ACTIVE` with an immutable
  `reliance_link_basis` row, and the platform's router mapping is written — keyed by an opaque
  `issuer_lineage_ref`, which only the router can resolve.
- The issuer's status changes reach the relier as **notices**, derived by a platform consumer of the
  issuer's outbox: revoked, suspended, reinstated, superseded, key compromise. The issuer's transaction
  never reads a link row and never learns a count.
- Bank B can read its own links and their basis, and suspend, reinstate or revoke them. No query returns
  another institution's blocks, links or counts; there is no traversal, and no API creates a link.
- The holder can list the consents they gave and the links that resulted, and challenge one ("this was
  not me") — which suspends it.
- A consent withdrawn or a relier block closed moves the link to `RETENTION_ONLY`, and the sweeps expire
  and close links as their validity and retention pass.

## Batches

| # | Serves | Batch |
|---|---|---|
| 1 | T-GR-01, T-SM (link FSM) | ✅ **Foundations.** The Reliance Link machine (§30.11, including the reserved Phase 5 states left out of the DB CHECK) in the conformance suite. Migration: `reliance_links`, `reliance_link_basis` (append-only, with the trigger that refuses a basis without a `DELIVERED` transfer and a `VERIFIED` reuse session of the same institution — invariant I11), `reliance_link_events`, the router mapping, and `institution_notices`. The opaque `issuer_lineage_ref` as a keyed digest |
| 2 | T-GR-02, HG-REUSE-INTAKE | **Reuse intake.** `ONBOARDING_REUSE` sessions: the session type and its stage (`REUSE_EVIDENCE_PENDING → REUSE_EVIDENCE_VERIFIED`), the `CREDENTIAL_REUSE_INTAKE` check and its `CREDENTIAL_REUSE` evidence. The intake verifies the delivery as a relier must: the issuer's signature and receipt against the registry snapshot, the presentation receipt's audience, nonce and credential digest, every disclosed claim against its commitment, and the purpose. `HG-REUSE-INTAKE` on the result |
| 3 | T-GR-03, T-GR-04 | **Link creation.** On `VERIFIED`: the block activated (or referenced for `LINK_ONLY`), the link inserted `ACTIVE`, its basis appended, the router mapping written — one transaction, no API. A second reuse for the same pair appends a basis and extends `reliance_valid_until` rather than creating a second link; an `EXPIRED` link is renewed. The relier's policy section for reuse (`reuse_onboarding`) |
| 4 | T-GR-05, T-GR-06 | **Notices and routing.** A platform consumer of the issuer's outbox derives notices into the relier's tenant in the same transaction as consuming the event: revoked, suspended, reinstated, superseded, and the key-compromise notice with its SUSPECT window. The default relier action per §8.4. `GET /api/v1/notices` and `POST /api/v1/notices/{id}/acknowledge`. The issuer's own transaction reads no link and receives no count |
| 5 | T-GR-07, T-GR-08 | **The relier's own links, and the holder's.** `GET /api/v1/reliance-links?block_id=`, `GET /api/v1/reliance-links/{id}` with its basis, and suspend, reinstate and revoke with reasons. The holder channel's consent history (`GET /api/v1/holder/sessions/current/consents`) and the link challenge (`POST /api/v1/holder/reliance-challenges`), which suspends the link. The visibility matrix (§8.3) as tests |
| 6 | T-GR-09, EP-retention | **Ends.** A consent withdrawn or a relier block closed moves its links to `RETENTION_ONLY` and the router mapping inactive; the sweeps expire links past `reliance_valid_until` and close them past `retention_until`. Withdrawal's notice to the recipient, carried from Sprint 1.6 |
| 7 | Gate 1B items | **Drill, docs, review.** A committed drill with the real binaries: Bank A issues, Bank B transfers and onboards on it, the link exists and Bank A cannot see it; then a revocation at Bank A that reaches Bank B as a notice, a holder challenge, and a withdrawal. Mutation checks. Docs as built. The pass against the design before the sprint is called done |

**Practical note on Batch 1 (foundations).**

- **The machine.** `internal/domain/reliance` holds §30.11 as its 13 transitions, registered in the
  conformance suite as the 22nd machine. `ACTIVE` is the initial state and re-enterable, because a second
  presentation of the same lineage appends a basis rather than making a second edge.
  - The actor sets are the graph's privacy: the platform alone creates, expires, keeps for retention and
    closes; the relier and governance suspend, reinstate and revoke; the holder may only suspend — that is
    the challenge — and the issuer can do nothing to a relier's link at all. Each of those is a test.
  - The reserved Phase 5 states (`PROPOSED`, `MATCH_EVIDENCE_PENDING`, `REJECTED`) are in neither the
    machine nor the DB CHECK, and a test asserts their absence. The design's table is restated in a test
    both ways round: every row present, and nothing present that is not a row.
- **The opaque lineage reference.** `reliance.LineageRef` is
  `HMAC(index key, "ukyc/reliance-lineage/v1|" ‖ issuer_institution_id ‖ "|" ‖ lineage_id)`. A test pins
  the preimage and the key purpose through a recording keyring, because a reference outlives the code
  that derived it: every link ever written holds one, and a derivation that quietly changed its domain
  tag or the order of its parts would orphan them all with nothing to say why.
- **Migration 000030.**
  - `reliance_links`: one per `(relier_block_id, issuer_lineage_ref)`, validity ordered, and a retention
    date required once the link is kept rather than relied on. The state CHECK lists the six Phase 1
    states only. It holds the issuer's institution — which the relier already knows from the credential —
    and no issuer block, subject or credential id.
  - `reliance_link_basis`: append-only, one row per transfer, naming the whole provenance (the reuse
    session, the decision, the consent, the authorization, the five evidence rows, the credential and
    presentation-receipt digests, and the claims disclosed).
  - **Invariant I11 as a trigger.** A basis is refused unless the transfer is `DELIVERED`, its
    authorization's audience is the link's own institution, and the reuse session is `VERIFIED`,
    `ONBOARDING_REUSE`, and that institution's own. There is no API that creates a link; this is what
    makes that true of the database as well.
  - `reliance_link_events` (append-only), `reliance_routes` in the platform's tenant, and
    `institution_notices` in the recipient's own vocabulary — its link, its block, its credential, never
    another institution's identifier. Exercised up, down and up again.
- **Tests.** The machine row by row; the Phase 5 absence; the actor rules; the lineage preimage; and,
  against the database, the basis trigger condition by condition, one link per pair, the reference opaque
  and stable, and the provenance and history append-only. A `testenv.Delivered` helper drives a whole
  transfer — request, engage, share, select, validate, consent, capture, deliver — so that what is built
  on a delivery does not have to rebuild one.
  - A reuse session is written directly in the tests, because reuse onboarding arrives in batch 2. It is
    the only stand-in, and batch 3 replaces it with the real session.
- **Mutation checks.** 17, all killed — 11 against the machine and the derivation, 6 against the schema.
  Four found real gaps, and the tests are stronger for them:
  - The machine's table test only checked that each design row existed, so a machine with an **extra**
    row survived (a `REVOKED` link could be renewed). It now compares both directions.
  - The lineage derivation had no pinned preimage, so dropping the domain tag or swapping the order of
    its two parts survived. The recording-keyring test above closes that.
  - The basis test's only case named a reuse session that did not exist, so it was refused by the foreign
    key and **all four** trigger conditions could be deleted without a failing test. Each condition now
    has a case of its own that reaches it, plus one earned basis that is accepted — a guard that refuses
    everything is not the guard the design asked for.
  - The append-only test covered the history but not the provenance, so the basis could be made
    updatable. It now tries to rewrite the disclosed claims and the policy version too.

## Decisions Recorded Up Front

| Topic | Decision |
|---|---|
| `issuer_lineage_ref` | `HMAC(platform routing key, issuer_institution_id ‖ credential_lineage_id)` under the platform's digest keyring (§9.2). The relier stores it and cannot reverse it; only the router resolves it. It is not a credential id, so a relier cannot correlate two credentials of one lineage beyond the link it holds |
| Whose chain a link is audited in | The relier's, for the link and its lifecycle; the platform's, for the router mapping. The issuer's chain holds nothing about it — the same rule as the transfer's |
| Notices | Pulled, never pushed: `GET /api/v1/notices` with acknowledgement. Webhooks are Phase 2. A notice carries a coarse reason class and never the issuer's block, subject or any other relier |
| Link creation has no API | The only path is a `VERIFIED` reuse session, in its transaction. A database trigger refuses a basis row that does not name a `DELIVERED` transfer and a `VERIFIED` reuse session of the same relying institution (I11) |
| `LINK_ONLY` | A reuse session in link-only mode references the relier's **existing** block rather than activating a new one, and no claim is delivered. What the relier must confirm against its own block before linking is its policy's to say |
| Reserved Phase 5 states | `PROPOSED`, `MATCH_EVIDENCE_PENDING` and `REJECTED` are in neither the machine nor the DB CHECK. `MATCH_DERIVED` links need their own ADR |
| Liveness | Still stand-in. Before P1.12, ask the product owner for the engine path |

## Definition of Done (Sprint 1.7)

- [ ] Every batch committed with `verify.sh` green
- [ ] The Reliance Link machine in the conformance suite
- [ ] T-GR-01…09 green, and E2E-02 as a drill
- [ ] A reviewed pass against the design before the sprint is called done: 02 §8–9, 03 §13 (reuse intake),
      09 §28 (reuse), 10 §30.4 (reuse rows) and §30.11, 11 §31 (routing) and §33, 12 §34.2 E and G
- [ ] `docs/phase-status.md` and this plan updated as built

## Out of Scope

- KYC change propagation (P1.14, [18](18-kyc-change-propagation.md)): the change machines, `lineage_seq`,
  `UPDATE_DELIVERY` consent and the stale report. Sprint 1.8.
- The liveness engine adapter, its contract files and conformance (P1.12, Sprint 1.8).
- Match-derived links, blind indexes and any traversal (Phase 5).
- Webhooks for notices (Phase 2).
