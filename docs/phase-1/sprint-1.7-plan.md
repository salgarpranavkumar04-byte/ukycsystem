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
| 2 | T-GR-02, HG-REUSE-INTAKE | ✅ **Reuse intake.** `ONBOARDING_REUSE` sessions: the session type and its stage (`REUSE_EVIDENCE_PENDING → REUSE_EVIDENCE_VERIFIED`), the `CREDENTIAL_REUSE_INTAKE` check and its `CREDENTIAL_REUSE` evidence. The intake verifies the delivery as a relier must: the issuer's signature and receipt against the registry snapshot, the presentation receipt's audience, nonce and credential digest, every disclosed claim against its commitment, and the purpose. `HG-REUSE-INTAKE` on the result |
| 3 | T-GR-03, T-GR-04 | ✅ **Link creation.** On `VERIFIED`: the block activated (or referenced for `LINK_ONLY`), the link inserted `ACTIVE`, its basis appended, the router mapping written — one transaction, no API. A second reuse for the same pair appends a basis and extends `reliance_valid_until` rather than creating a second link; an `EXPIRED` link is renewed. The relier's policy section for reuse (`reuse_onboarding`) |
| 4 | T-GR-05, T-GR-06 | ✅ **Notices and routing.** A platform consumer of the issuer's outbox derives notices into the relier's tenant in the same transaction as consuming the event: revoked, suspended, reinstated, superseded, and the key-compromise notice with its SUSPECT window. The default relier action per §8.4. `GET /api/v1/notices` and `POST /api/v1/notices/{id}/acknowledge`. The issuer's own transaction reads no link and receives no count |
| 5 | T-GR-07, T-GR-08 | ✅ **The relier's own links, and the holder's.** `GET /api/v1/reliance-links?block_id=`, `GET /api/v1/reliance-links/{id}` with its basis, and suspend, reinstate and revoke with reasons. The holder channel's consent history (`GET /api/v1/holder/sessions/current/consents`) and the link challenge (`POST /api/v1/holder/reliance-challenges`), which suspends the link. The visibility matrix (§8.3) as tests |
| 6 | T-GR-09, EP-retention | ✅ **Ends.** A consent withdrawn or a relier block closed moves its links to `RETENTION_ONLY` and the router mapping inactive; the sweeps expire links past `reliance_valid_until` and close them past `retention_until`. Withdrawal's notice to the recipient, carried from Sprint 1.6 |
| 7 | Gate 1B items | ✅ **Drill, docs, review.** A committed drill with the real binaries: Bank A issues, Bank B transfers and onboards on it, the link exists and Bank A cannot see it; then a revocation at Bank A that reaches Bank B as a notice, a holder challenge, and a withdrawal. Mutation checks. Docs as built. The pass against the design before the sprint is called done |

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

**Practical note on Batch 2 (reuse intake).**

- **The session.** `CreateReuseSession` opens an `ONBOARDING_REUSE`/`CLAIMS` session on a delivery the
  institution has collected, over the same `POST /api/v1/verification-sessions` the design gives it
  (§34.2 A), with `transfer_session_id` in place of a document. §30.4's preconditions are read in the
  inserting transaction: the institution is ACTIVE and may rely, the transfer is `DELIVERED`, and this
  institution is its audience — another institution's delivery is *not found*, not refused.
  - One live reuse session per delivery, held by a partial unique index rather than by a query: a
    delivery is one holder's one presentation, and onboarding on it twice would make two customers from
    one consent. A session that was cancelled or expired decided nothing, so the relier may start again;
    a rejected one has decided, and may not.
  - The session provisions its own `PROVISIONAL` block, whose `origin` is `ONBOARDING_REUSE` — read from
    the session rather than passed in, so what a block says it came from cannot disagree with what made
    it. `LINK_ONLY` is refused until link creation builds it.
- **The intake** (`internal/domain/reuse`) is a `verification.Provider` like any other check, so it gets
  the same leases, attempts and evidence. It verifies the delivery as a relier must, trusting the
  platform for none of it: the issuer's signature and transparency receipt against a registry snapshot,
  the presentation receipt under a root-certified `presentation_binding` key and addressed to this
  institution and this presentation, every claim opened against the issuer's own commitment, and the
  purpose against the relier's own `reuse_onboarding` policy.
  - The relier-side checks now live once, in the isolated `internal/verifier`
    (`PresentationReceipt`, `OpenDisclosures`), and `trustctl delivery verify` calls the same code: what
    the gateway checks for its reliers is what a relier can check for itself.
  - `Check` is a pure function of the delivery, its standing, the snapshot and the policy, so every path
    through it is tested — including the ones a working platform never produces.
  - **The evidence's provider class is the holder check's, not the intake's own.** The cryptography is
    exact, but reuse is only ever as good as the check that put the holder in front of the issuer's
    reference: a stand-in there is a stand-in here, and `HG-PROV` refuses it outside dev.
  - The intake judges under the policy the session froze, not the one loaded now, and answers only for
    the delivery its own session names.
  - A registry that cannot be read is `UNKNOWN` (`TRUST_DATA_STALE`), never a refusal: nothing is decided
    from trust data the platform cannot verify.
- **Where the batch stops.** A verified reuse decision is recorded and stands, and its effects — the
  relier's block and the reliance link — are one transaction that batch 3 brings. Until then the session
  waits at `DECISION_MADE`, which is what an effect that has not finished looks like anyway. A *rejected*
  reuse session is complete: its provisional block is discarded, as §11.5 says.
- **Deviations, recorded.**
  - The `reuse_onboarding` policy section moved from batch 3 to here: a session cannot be created without
    the check plan it freezes. `link_only` stays out until batch 3 builds it.
  - `features-v0` required a document, a capture and a match of every session, so every reuse session
    scored `ERRORED(MISSING_FEATURE)` and went to manual review. The required set is now per session
    type, with `reuse_intake` derived from the `CREDENTIAL_REUSE` evidence (09 §27.3, as built). The
    schema version is unchanged, and the golden file for full sessions with it.
  - §24's cascade at intake time is one rule, not four: of everything that must hold for a release, only
    the consent can change between the relier collecting a delivery and onboarding on it. Collecting it
    exercised the authorization, and an EXERCISED authorization stays that way. Anything else that would
    stop a release is the retrieval's to refuse, under its own reason code, so a relier can tell "the
    basis is gone" from "the platform would not hand it over".
- **Mutation checks.** 19, all killed. Four found real gaps:
  - a single-claim delivery made "no claim at all" and "this claim is not the issuer's" the same
    refusal, so the commitment check could be deleted unnoticed. They are now separate rules with
    separate reasons, checked in that order.
  - nothing reached `SUSPECT`: the compromise test declared a key compromised from its registration,
    which is `INVALID` (revoked at issuance), not the window. It now runs the window properly — with a
    verifier of its own, because one verifier that has accepted a checkpoint refuses an unrelated
    snapshot of the same registry as a rollback, exactly as §20.4 says it should.
  - the two overlapping refusals above hid each other.
  - a check scheduled against another session's delivery had no test; it is a permanent error now, with
    one.

**Practical note on Batch 3 (link creation).**

- **What a verified reuse session leaves.** The relier's block holds the claims the holder disclosed to
  it, `ACTIVE` with its first version; the relier's graph holds one link to the issuer's lineage, with the
  purpose of the originating transfer and the credential's own validity as its `reliance_valid_until`; and
  the platform's tenant holds the router mapping. The link's terms are taken from the intake's evidence —
  the credential's assurance, its validity, the holder check's method and class — rather than from the
  issuer's own rows, so every term traces to the record that justified it.
- **Ordering, and what it buys.** The block is activated first, on its own, as an initial onboarding's is.
  The link, its basis and the router mapping are then written **in the same unit as the session's move to
  `VERIFIED`, after that move** — because the I11 trigger refuses a basis whose reuse session has not
  verified. So a link cannot exist without the decision behind it, and a session cannot reach `VERIFIED`
  while the relier's graph refuses its link: the unit rolls back, the session stays `DECISION_MADE`, and
  the error says why. §8.5 asks for one transaction around the block as well; this is one step short of
  that, and the batch's tests pin what the ordering guarantees instead.
- **A second presentation is the same relationship** (§9.4 Q13). `LINK_ONLY` sessions link a customer the
  relier already holds: no claim is delivered, the block is not touched, a basis is appended and the
  reliance is extended — never shortened. An `EXPIRED` link is renewed the same way. A link the relier has
  suspended or revoked is **not** revived by a new presentation: clearing it is the relier's decision, and
  until then the session cannot verify on it.
- **Deviations and open questions, recorded.**
  - **The lookup index is not comparable across origins.** A block onboarded by reuse has no document of
    its own, so its index is computed over the identifying claims it does have. A relier that already
    holds a directly-onboarded block for the same person therefore does not collide on it, and the unique
    constraint will not catch that duplicate; `LINK_ONLY` is the path that avoids it. Whether the index's
    definition should change (or a claim-fingerprint duplicate check should run for reuse) is a design
    question, raised in the sprint's design pass rather than settled in a batch.
  - `identity_block_versions` required at least one document per version. Migration 000032 relaxes it to
    "documents or evidence": which of the two applies is the block's origin, which the service knows and
    a row-level CHECK cannot see.
  - A claim set with no documents is now well-formed in itself; whether a block may hold one is the
    version request's rule, by origin. A fingerprint is recorded only for claims the block has, so a
    later refresh cannot read an absent document as a document that changed.
  - The `link_only` policy context arrives here, with the sessions that need it.
  - `reliance_routes.tenant_id` is the **relier's** tenant, not the platform's: it is where a notice about
    that lineage has to be routed (§8.6 query G4). What makes the table the platform's is that no
    institution may read it and that writing a mapping is accounted for in the platform's own chain —
    which is how it is built. Migration 000030's comment reads as though the row itself sat in the
    platform's tenant; the row is platform-internal, and its tenant is the destination.

**Practical note on Batch 4 (notices and routing).**

- **The router is the platform's, not the issuer's.** It consumes the issuer's outbox as a separate
  consumer (`credential` and `signing_key` topics), resolves the lineage through the router's own mapping,
  and writes a notice into each relier's tenant. The issuer's transaction reads no link and learns no
  count — tested by looking in the issuer's tenant for notices, events and rows, and finding none.
- **What a notice says.** Its subject is the recipient's own link; what happened is a notice type and a
  reason *class*. The issuer's own reason code stays with the issuer: an `ADMINISTRATIVE` revocation
  reaches the relier as `ISSUER_REVOKED`, and the test asserts the class is not the code.
- **Default actions** (§8.4): a revocation or a suspension upstream suspends the link; a supersession
  tells the relier and changes nothing; a key compromise suspends what it signed inside the window and
  tells the rest. The mapping is restated as a table test, the way the machines are.
- **Clearing.** A reinstatement upstream clears **only a suspension the router itself made**. A link the
  relier suspended, or the holder challenged, is not un-suspended because the issuer changed its mind.
  That needed §30.11's reinstate row to admit `SYS:router` beside RP and GOV — recorded in the design as
  built, with the "only its own" guard in the router, because the machine cannot see who suspended what.
- **Redelivery.** A notice names the event it came from (migration 000033), and the unique constraint is
  on that rather than on `created_at`. A worker that wrote the notices and then failed to mark the message
  done is doing its job; the second delivery writes nothing. The test hands the same event to the handler
  twice and checks the notice's own timestamp did not move.
- **Reading and acknowledging.** `GET /api/v1/notices` and `POST /api/v1/notices/{id}/acknowledge`, both
  scoped to the caller's tenant and in the BOLA suite. Whether an acknowledgement is the first is the
  database's to decide, in the write itself; only the one that wins writes the audit record, in the
  recipient's own chain.
- **Mutation checks.** 18, all killed. Two of the tests they forced are worth naming: the redelivery test
  was vacuous (a second worker never re-claims a finished message, so it now calls the handler directly),
  and the compromise window and the key-revocation filter are now pure functions with a table test, since
  an orderly key retirement is not something the test stack can stage cheaply.

**Practical note on Batch 5 (the relier's links, and the holder's).**

- **The relier's graph, and only its own.** `GET /api/v1/reliance-links?block_id=` (G1) and
  `GET /api/v1/reliance-links/{id}` (G2, with the presentations behind it and the link's history), plus
  suspend, reinstate and revoke, each with a reason. Every read is by this institution's own block or its
  own link; a link of another's is *not found*, and the lifecycle calls are not found either, because the
  unit's own lock is taken by tenant and link together. There is no listing by issuer or by lineage, and
  no count of anything: those are the queries §8.6 does not have.
- **A link's history** is written for every move, with the reason and the kind of actor behind it, and is
  append-only. A move with no reason code is refused before anything is written; the database's own CHECK
  is the second line, not the first.
- **Ends and routing.** A revoked or retained link gets a retention date — the database refuses one
  without it, because a record kept for no stated period is kept forever — and stops being routed to. A
  *suspended* link keeps its mapping: a suspension is how it waits for news, and the news it waits for is
  usually the issuer reinstating what it rests on.
- **The holder's own history** (`GET /api/v1/holder/sessions/current/consents`, query G5). The holder is
  the one party who may see every institution that received this credential — they consented to each one —
  so the list names each recipient as the registry names it, with the link it produced. It carries nothing
  of the relier's internal records.
- **The challenge** (`POST /api/v1/holder/reliance-challenges`) suspends the link and nothing more:
  whether the reliance was wrong is the relier's to find out, and the holder's word is enough to stop it
  being relied on meanwhile. The lineage bounds it — a link of another credential is not theirs to
  challenge — and the history records *which* holder said so, while the relier's view does not carry the
  holder's session.
- **Mutation checks.** 12, all killed. One was not expressible and was dropped rather than left as a
  survivor: the API cannot act on another institution's link because the tenant is part of the lock the
  kernel takes, not a check this code performs.

**Practical note on Batch 6 (ends).**

- **Three ways a link ends, and none of them is a deletion.** The holder takes their consent back; the
  relier closes or revokes the block the reliance was about; or the reliance simply runs out. The first
  two leave the link `RETENTION_ONLY` — kept, relied on by nobody — because a relier still has to be able
  to say what it once relied on and why. The third expires it, and a later sweep closes it when its
  retention has passed. The provenance survives closure: a closed link still has its basis rows.
- **Withdrawal** is routed, not cascaded in the holder's own transaction: which institutions relied on a
  consent is not something the holder's request needs to know, and the consent is withdrawn whether or not
  the links follow in the same instant. Each relier is told (`CONSENT_WITHDRAWN`, class `HOLDER_DECISION`).
- **The block cascade** uses the kernel's existing `identityblock.Dependent`, so the links move in the
  block's own unit, locked with it in the canonical order — no new mechanism. A **suspended** block leaves
  its links alone: a block suspended while something is looked into is still the relier's customer. The
  cascade is recorded as the platform's act, not the institution's: the relier closed its block, and the
  platform, following that, stopped relying.
- **The sweeps** take the tenants a deployment serves, like every other sweep here, and a move something
  else made first is left where it now is rather than forced.
- **One equivalent mutant, recorded.** Widening the closure sweep to `EXPIRED` links changes nothing: an
  expired link has no retention date (only being kept sets one), and the machine has no `EXPIRED → CLOSED`
  transition, so the sweep's own refusal is the machine's.
- **Mutation checks.** 11: 10 killed, 1 equivalent as above.

**Practical note on Batch 7 (drill, docs, review).**

- **`scripts/drills/reuse.sh`**, 55 checks with the real binaries: Bank A issues, the holder presents to
  Bank B, Bank B onboards on what it received, and then everything that changes a reliance afterwards —
  the holder's own consent history, a challenge, Bank A's revocation arriving as a notice, and the
  withdrawal that ends it. It reuses the transfer drill's setup and stands on its own database and ports.
- **What the drill found that the tests did not.**
  - **Reuse sessions were never driven.** The service's session sweeper selected sessions in the full
    onboarding's states, and a `CREATED` session only when it had a document. A reuse session has no
    document, so nothing ever advanced it: the API created it and it sat there. Unit tests drive sessions
    explicitly, so only a running deployment could show this. The sweeper now drives the reuse states, and
    expires them.
  - **The issuance drill's policy edit broke on a new section.** It inserted `cdd_refresh` before a
    comment line that was no longer the end of the onboarding block. It now anchors on the block's end
    rather than on a comment, so adding a section to the fixture cannot silently produce an invalid
    policy.
  - A one-second sleep for the signing agent was enough on a warm binary and not on a cold one; the drill
    waits for the port.
- **Docs as built**: the README's reuse section, 12 §34.2 groups E and G, 02 §8.5's ordering note and the
  open question about the lookup index across origins, and 10 §30.11's reinstate row.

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

## Sprint Review

**Delivered (2026-09-29):** all seven batches, in seven commits — `e97921a`, `47e88dc`, `8759af0`,
`5b2b243`, `f286199`, `ac3fd7f`, and this one.

- **The sprint goal is met.** Bank B can finish onboarding its customer on a delivery it received, and
  the connection that results is a record Bank B owns, Bank A cannot see, and the holder can see and
  challenge:
  - The platform's intake verifies the delivery as a relier must, and Bank B's own policy decides.
  - On VERIFIED, Bank B's block holds the disclosed claims and its graph holds one link — written in the
    same transaction as the decision, after it, because the database refuses a basis before then.
  - A second presentation of the same lineage extends that link rather than making another; a link the
    relier has suspended is not revived by one.
  - Bank A's revocations, suspensions, reinstatements and key compromises reach Bank B as coarse notices
    about Bank B's own link, with the platform's default action already applied — and Bank A is told
    nothing in return, which the drill checks by looking in its tenant and finding nothing.
  - The holder sees every institution that received their credential, and can say of any link that it was
    not them.
  - A withdrawn consent or a closed block leaves the link kept and relied on by nobody; the sweeps expire
    and close links as their dates pass. Nothing is deleted.
- **Scale.** 33 migrations; 69 API routes; 22 machines in the conformance suite; 47 packages (810 tests)
  and 42 under the dev tag; four process drills — the trust registry (25), issuance (23), the transfer
  (32) and reuse (55).
- **Mutation checks this sprint.** 96 across the batches: 94 killed, one recorded as equivalent (the
  machine refuses what the widened sweep would have allowed) and one not expressible (the API cannot act
  on another institution's link, because the tenant is part of the lock the kernel takes).

**The pass against the design.** Section by section, every row and field: built, or recorded with a
reason.

| Section | Result |
|---|---|
| 02 §8.1–8.2 What a link is, and is not | Built. The link is the relier's, directional and presentation-derived; no traversal exists, and the only cross-institution reference is the opaque lineage ref |
| 02 §8.3 Visibility matrix | Built and tested row by row: the relier sees its own, the issuer nothing, the holder every recipient of their own credential |
| 02 §8.4 Status-notice routing | Built, all five rows. The router is a separate platform consumer; notices carry a class, never the issuer's own reason code. `reliance_notices` in the design's text is `institution_notices` here (batch 1), one table serving every institution's notices |
| 02 §8.5 Link creation | Built, with the ordering recorded as built: the block first, then the link with the session's move to VERIFIED in one unit. §8.5 asks for all of it in one transaction; the I11 trigger is what makes the weaker ordering sound |
| 02 §8.6 Traversal (G1–G5) | Built as the five queries and nothing else. G4 is the router's alone and has no API |
| 02 §9.1–9.2 Link semantics and record | Built. Every recommended field is either a column or a basis row; `holder_verification_assurance` is method/provider class/level, with no numeric confidence |
| 02 §9.3 Link types | `CREDENTIAL_RELIANCE` and `EXISTING_CUSTOMER_LINK` built; `MATCH_DERIVED` and its three states remain absent from the machine and the CHECK |
| 02 §9.4 Q13 (a second presentation) | Built: one link, another basis, a longer reliance — never a shorter one |
| 03 §11.3, §11.5, §13.3 Intake and its evidence | Built. `CREDENTIAL_REUSE_INTAKE` produces `CREDENTIAL_REUSE` in the `ONBOARDING_REUSE` context; the VERIFIED effects are the block and the link |
| 09 §28.2 HG-REUSE-INTAKE | Built, with the four conditions the design names, each with a test that reaches it |
| 09 §28.3 Policy configuration | Built as `reuse_onboarding` (purposes + `claims` + `link_only`), recorded in the design as accepted since this sprint |
| 09 §27.3 Scoring input | Amended as built: the required feature set is per session type, because a reuse session has no document, capture or match of its own |
| 10 §30.4 REUSE rows | Built: `CREATED → REUSE_EVIDENCE_PENDING → REUSE_EVIDENCE_VERIFIED → SCORING → DECISION_MADE → VERIFIED`, with the hard-gate failure path and expiry |
| 10 §30.11 Reliance Link | Built row by row, restated as a test both ways round. One amendment: the reinstate row admits `SYS:router`, for the one case §8.4 gives it |
| 11 §31 Event model | Built: routing is a separate consumer of the issuer's outbox, and a redelivery writes nothing new |
| 11 §33 Data model | Built. `reliance_router_map` is `reliance_routes` here, with `tenant_id` holding the relier's tenant as the design's `relier_tenant_id` means it; `reliance_link_events` carries `from_state`/`to_state` rather than one `event_type`, which is strictly more |
| 12 §34.2 E and G | Built, with the as-built notes written into the contract |

**Deferred, with reasons.**

- **The lookup index across origins** (02 §8.5's new open question): a reuse block and a directly
  onboarded block for one person do not collide, so a duplicate can exist between them. `LINK_ONLY` is
  the path that avoids it; the definition needs a decision before Phase 5's matching work.
- **Webhooks for notices** stay Phase 2, as the design says. Notices are pulled.
- **`MATCH_DERIVED` links, blind indexes and traversal** stay Phase 5, untouched.

## Retrospective

- **The drill earned its place again.** Every unit test drove sessions by hand, so nothing showed that a
  running deployment never advanced a reuse session at all. One drill run found it, and two other
  latent faults beside it. The lesson from Sprint 1.6 holds: a batch is not finished by its tests.
- **Mutation testing keeps finding the tests' blind spots rather than the code's.** Of 96 mutants, the
  ones that survived first time were nearly all cases where two checks covered each other — a refusal
  reached for the wrong reason, a redelivery test that never redelivered, an assertion that compared a
  class with an identical reason code. Separating them cost a few lines each and made the tests say what
  they meant.
- **The design's own tension is worth recording.** §8.4 gives the platform a default action on a
  reinstatement; §30.11 gave reinstatement to the relier and governance alone. Building both showed the
  gap, and the narrower rule — the router clears only what it suspended — is now in the machine, the
  code and the design.
- **What to carry into Sprint 1.8.** The liveness adapter (P1.12) needs the engine's current path from
  the product owner before anything is integrated, and the KYC change propagation (P1.14) will touch the
  same notice routing this sprint built.

## Definition of Done (Sprint 1.7)

- [x] Every batch committed with `verify.sh` green
- [x] The Reliance Link machine in the conformance suite
- [x] T-GR-01…09 green, and E2E-02 as a drill (`scripts/drills/reuse.sh`, 55 checks)
- [x] A reviewed pass against the design before the sprint is called done: 02 §8–9, 03 §13 (reuse intake),
      09 §28 (reuse), 10 §30.4 (reuse rows) and §30.11, 11 §31 (routing) and §33, 12 §34.2 E and G
- [x] `docs/phase-status.md` and this plan updated as built

## Out of Scope

- KYC change propagation (P1.14, [18](18-kyc-change-propagation.md)): the change machines, `lineage_seq`,
  `UPDATE_DELIVERY` consent and the stale report. Sprint 1.8.
- The liveness engine adapter, its contract files and conformance (P1.12, Sprint 1.8).
- Match-derived links, blind indexes and any traversal (Phase 5).
- Webhooks for notices (Phase 2).
