# Sprint 1.8 Plan — KYC Change Propagation (P1.14)

_Status: COMPLETE (2026-10-02). Phase 1B, fifth sprint. Builds on Sprint 1.7 (reuse onboarding, the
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
| 1 | T-SM (three machines), T-KC-02 (database half) | ✅ **Foundations.** The KYC change machine (§D), the propagation machine (§E) and the notification machine (§F) in the conformance suite. Migration: `kyc_changes`, `change_propagations`, `propagation_dependents`, `change_notifications`, `dependent_states`, and `credentials.lineage_seq` + `supersedes_credential_id` with the constraint that a successor's sequence is exactly its predecessor's + 1 |
| 2 | T-KC-16, T-KC-17 | ✅ **The issuer's change.** `POST /api/v1/identity-blocks/{block_id}/changes` and its read; validation against the institution's policy; the change-scoped `CDD_REFRESH` session; consuming that session's outcome; the block version; and the three ends — `CHANGE_REJECTED`, `REVERIFICATION_FAILED`, `NO_REISSUANCE_REQUIRED`. One open change per block |
| 3 | T-KC-01, T-KC-02, T-KC-03 | ✅ **Re-issuance and the hand-off.** An issuance job per affected lineage carrying `supersedes` and the next sequence; material changes revoking the predecessor at once; non-material ones superseding it in the same unit as the successor; `KYCIdentityChanged` committed with it. History proved immutable: V1, C1 and the earlier decisions byte-identical before and after |
| 4 | T-KC-04, T-KC-09, T-KC-14 | ✅ **Impact analysis.** The platform's propagation record, started by `KYCIdentityChanged` and by the status events Sprint 1.7 already routes. Every dependent considered and recorded with its eligibility reason (§G.1); notifications created for the eligible; an older unacknowledged notification for the same lineage and link superseded. The issuer's blindness tested by looking in its tenant and finding nothing |
| 5 | T-KC-05, T-KC-07, T-KC-08, T-KC-10 | ✅ **The relier's inbox.** `GET /api/v1/change-notifications` in sequence order, `GET /{id}` (first fetch → `DELIVERED`), and `POST /{id}/acknowledge` with an outcome and a `lineage_seq`. `dependent_states` upserted under the sequence rule, so a stale acknowledgement never lowers what was applied. The notice carries names and never values, intersected with what this relier was disclosed |
| 6 | T-KC-06, T-KC-11, T-KC-13 | ✅ **Retrieval and the ends.** The holder's standing `UPDATE_DELIVERY` consent and its authorization; `POST /{id}/retrieve` with every release re-check and the lineage-continuity check; refusal without it. The acknowledgement window: the sweeper expiring notifications and timing out the propagation, the stale report, and a late acknowledgement still accepted. Revocations propagate with no retrieval and cannot be opted out of |
| 7 | T-KC-12, T-KC-15, Gate 1B | ✅ **Drill, docs, review.** A committed drill with the real binaries: Bank A changes an address, Bank B is notified, retrieves, verifies and applies; a material change; a relier that never answers. A transfer of C1 in flight when C1 is superseded fails closed. Mutation checks. Docs as built. The pass against the design before the sprint is called done |

**Practical note on Batch 1 (foundations).**

- **Three machines, because the flow has three owners.** `internal/domain/kycchange` holds §D as
  `Machine` (11 states), §E as `PropagationMachine` (9) and §F as `NotificationMachine` (8), registered
  as the conformance suite's 23rd, 24th and 25th. The issuer's change ends at `NEW_CREDENTIAL_ISSUED`;
  the platform's propagation begins from that event, and the issuer has no window on it.
  - Each design table is restated in a test both ways round — every row present, nothing present that is
    not a row — and the ends that are not the happy one are named: a change that is not allowed, a
    re-verification that does not verify, and a change that touches no credential each stop somewhere of
    their own, and none of them alters the block.
  - **The actor sets are the record's integrity.** Fetching and acknowledging are the relier's *alone*
    (asserted as exactly one actor kind, not merely "a relier may"): an outcome is the relier's statement
    about its own customer, and a service that could make it could forge it. The propagation admits no
    institution, relier or holder at all. An institution records a change to its own customer but does
    not declare its own hand-off.
- **A deviation, recorded.** §F draws a self-loop on `RETRY_PENDING`. The kernel reserves re-entry for
  initial states, and a state that re-entered itself on every attempt would fill the event stream with
  news of nothing having changed, so a further failed attempt raises `attempts` and pushes `available_at`
  on a row that is already retrying. The code says so and a test asserts the transition is absent.
- **Migration 000034.**
  - `credentials.lineage_seq`, with a recursive-CTE backfill down the existing `supersedes` chains — the
    chain is the source, never the issuance time — and `UNIQUE (lineage_id, lineage_seq)`.
  - A `BEFORE INSERT` trigger: a credential that supersedes nothing is the first of its lineage, and a
    successor sits exactly one place after the credential it names, in that credential's own lineage
    (§A.2 rule 3). **Ordering never rests on a clock**, so a drifting one cannot reorder what succeeded
    what. The issuance pipeline reads the number from the predecessor rather than counting, and the
    database refuses any other.
  - `kyc_changes` with one open change per block as a partial unique index (§C.1): two changes to one
    customer at once would race to append a version, and the second would be deciding on what the first
    had not yet recorded. `change_seq` orders a block's changes, once each and for good.
  - `change_propagations`, one per `source_event_id`, so a redelivered message starts nothing new;
    `propagation_dependents`, **append-only**, where a dependent left out must carry a reason, because
    "who was not told, and why" is a question a system that records only the eligible cannot answer;
    `change_notifications`, one per dependent per propagation, where an acknowledgement is whole or
    absent; and `dependent_states`, keyed by `applied_lineage_seq`. Exercised up, down and up again.
- **Tests.** The three tables row by row, the actor rules, and against the database: a lineage's order
  enforced case by case (a skipped place, a reused one, a credential that claims to be first, one that
  leaves its lineage, two successors racing on one predecessor), every one of §D's four ends freeing the
  block for the next change, and what a propagation considered kept as written. A `testenv.Linked` helper
  delivers a credential and onboards a relier on it, so everything that needs a row in the reliance graph
  — impact analysis, notices, the inbox — can ask for one.
- **Mutation checks.** 29, all killed: 16 against the machines and 13 against the migration, the latter
  run by weakening one rule in the live schema and putting it back. Three found real gaps:
  - The relier's actor set could be widened to admit the service, and nothing objected — so a service
    could have acknowledged on a relier's behalf. The test now requires those two triggers to name the
    relier and nobody else.
  - `propagation_dependents`' "ineligible must say why" rule and `change_notifications`' acknowledgement
    pairing had no case at all: the test that claimed to cover them only checked the source-event
    uniqueness above them. Both now have one, as do the append-only rule and one-notice-per-dependent.
  - The one-open-change index was *masking* `kyc_changes_seq_unique`: the only same-number case had a
    change open, so either rule could have refused it and dropping the constraint survived. The test now
    ends every change first, then reuses a number, which only the constraint can refuse.
- **Also in this batch.** `testenv.Route` drained the outbox for a fixed 20 rounds, which the full suite
  under `-race` could exhaust while other tests fed the shared platform tenant; it now stops when nothing
  this stack had queued by the call is left, rather than when the shared table falls quiet.

**Practical note on Batch 2 (the issuer's change).**

- **A change is not an edit.** `Changes.Detect` records what an institution says changed about its own
  customer — the type and the claim *names*, never a value — on an ACTIVE block with no open change. The
  block's own lock orders it, so `change_seq` is read and written under the lock that the version append
  also takes.
- **The institution's policy says what it will change.** A new `kyc_change` policy section lists the
  change types and, for each, the claims it may touch, with a rate limit per block. An institution with
  no such section records no changes at all: re-verifying a customer and re-issuing what was signed is a
  deliberate capability, not a default. A type that is not listed, a claim outside its type's list, a
  block that has changed too often, and a policy with no `cdd_refresh` to re-verify through are each a
  `CHANGE_REJECTED` with its reason on the record — an end, not an error, because nothing about the
  customer changed.
- **The re-verification is an ordinary CDD refresh**, in the institution's own tenant, under its own
  policy, opened by the service and saying so (`created_by = SYS:svc_change`). The session knows nothing
  of the change — a refresh is a refresh however it came to be asked for — and the change holds the
  session, one to one. *(Deviation from §D.2, recorded: the design puts `change_id` on the session; the
  pointer is on the change instead, under `UNIQUE (session_id)`, which is the same relation without a
  column on the busiest table in the system.)*
- **The change follows its session; it does not poll it.** A consumer of the institution's own outbox
  reads the session's end and the block's new version. The two arrive **in either order** — the version is
  appended inside the session's own verification — so whichever is second takes the change on, and the
  version is read from the block's record rather than from either message. A session that was rejected,
  expired or cancelled all mean one thing here: not verified, so nothing about the customer moves, and the
  block is exactly as it was.
- **What the new version means for what was signed.** A change ends at `NO_REISSUANCE_REQUIRED` when no
  live credential of the block states a claim that changed. A **material** change touches every one of
  them, whatever they state, because what changed is who the customer is rather than one field of them
  (§D.3) — and the block's existing cascade has already revoked them by the time the change reads them,
  so the query that finds "the credential a successor continues" admits a head this change itself revoked,
  and no other. Re-issuance is batch 3; the change waits at `IDENTITY_BLOCK_VERSION_CREATED`.
- **API.** `POST /api/v1/identity-blocks/{block_id}/changes` (onboarding role — the same principal that
  onboarded the customer) and its read, both in the route table, the authorization matrix and the BOLA
  suite. There is no route that lists an issuer's dependents, and nothing on this record names or counts
  one.
- **Mutation checks.** 20, 17 killed. Five found real gaps — a change with no claims named, an empty
  claim list in the policy rule, who opened the refresh session, a policy with no refresh at all, and a
  material change whose credential states none of the claims that changed (proved with a customer whose
  identity document is replaced while their subject stays the same). Three survive, each because a second
  mechanism already covers it, and each recorded rather than papered over:
  - Removing the **block lock** leaves the partial unique index to refuse the second change, which maps to
    the same `CHANGE_IN_PROGRESS`. The lock is what makes the refusal orderly rather than a race between
    two constraints, and the concurrency test passes either way.
  - `Allows` on a policy with **no change section** already refuses everything, because the zero value
    lists no type.
  - A **redelivered event** finds the same command id (`change:trigger:seq`) and replays as a no-op, so
    the state guard in front of it is the second of two defences. The test proves the outcome — a
    redelivery moves nothing — rather than which defence caught it.

**Practical note on Batch 3 (re-issuance and the hand-off).**

- **The pipeline already knew how.** Issuance continues the block's latest lineage, names its predecessor,
  takes the next `lineage_seq` and supersedes the predecessor in the same unit — so re-issuance is the
  change *asking* for a job, not a second issuance path. The change requests one for the session it
  re-verified through, records what it is about to replace in `kyc_change_credentials` **before** the job
  exists (so a successor can always be matched to what it succeeded, even if the process stops there), and
  then waits.
- **The hand-off.** `KYCIdentityChanged` carries the lineage, from and to credential ids, from and to
  sequence numbers, the class, the material flag, the changed claim *names* and the predecessor's status —
  and no value, no customer and no institution that relied on it. A test reads the payload and asserts the
  customer's own reference is not in it.
  *Deviation from §D.2, recorded:* the design commits the hand-off inside the credential's transaction. It
  is committed in the change's own transaction instead, driven by the credential's committed event, because
  the alternative is the credential pipeline knowing about KYC changes. Nothing is lost: the credential's
  event is in the same transactional outbox, so the hand-off follows it at least once (T-KC-15).
- **Material and non-material, as §D.3 asks.** A material change's predecessor is already `REVOKED` by the
  block's own cascade when the version is appended, and stays revoked when the successor arrives — it was
  contradicted, not replaced. A non-material one stays `ACTIVE` until the successor exists and then
  `SUPERSEDED`. Both are status events on an append-only log; neither edits a credential.
- **History is not rewritten, and a test says so in full.** `TestAChangeIssuesASuccessorAndRewritesNothing`
  snapshots version 1 (claim names, the sealed claims, its session and decision), the predecessor's own
  immutable bytes, digest, signature, lineage place and issue time, and the decision and evidence behind
  that version — and compares it after the whole change. A credential's *status* is deliberately not in the
  snapshot, because status is a projection of an append-only event log rather than part of what the
  credential states.
- **A failed re-issuance is the issuer's to clear**, and the change says exactly what to clear: the reason
  is the job's own (`SIGNING_AGENT_REFUSED`, not a generic one). Retry is the institution's or governance's;
  the issuance request it causes is still the platform's, because the job machine admits only a service or
  an issuer. A bank whose policy has stopped issuing, and a deployment with no issuer at all, each end the
  same way with their own reason rather than waiting for a successor nobody can make.
- **Migration 000035, a dependency this batch found.** One job per block version and policy made a *failed*
  attempt permanent: that block version could never be issued again, whatever the issuer fixed, so §D.2's
  retry row was unimplementable. The rule now applies to live jobs only (a partial unique index), which
  keeps what the rule is for — two live attempts must not race for one status index, and a repeated request
  returns the job already made — and makes a retry what the design says it is: a new attempt. The down
  migration refuses with a clear message where retries already exist, because restoring the stricter rule
  would mean discarding the record of what was tried.
- **A real bug the tests caught.** A change's command id was derived from `(change, trigger, change_seq)`,
  so a step that legitimately recurs — a re-issuance asked for a second time — was deduped away as a
  replay and the change silently stayed where it was. It is now derived from the version the caller read,
  which still dedupes a redelivered event from the same state and admits a genuine later occurrence.
- **Mutation checks.** 16, 14 killed. Two survive, both equivalent and recorded: without the "a successor
  names a predecessor" guard the lookup matches nothing anyway (the column is `NOT NULL`), and the
  "every lineage has its successor" guard cannot differ while a block has one credential lineage, which is
  all one-job-per-block-version allows. Five found real gaps, including the command-id bug above and the
  fact that nothing asserted the one-live-attempt rule at all.

**Practical note on Batch 4 (impact analysis).**

- **The platform's half, and the issuer's blindness.** `Propagations` consumes the issuer's hand-off
  (`KYCIdentityChanged`, class `REISSUED`) and its credentials' own status events (`REVOCATION`,
  `SUSPENSION`, `REINSTATEMENT`), resolves the lineage through the router's mapping, and writes
  everything in the platform's tenant. T-KC-14 is a test that looks for the propagation *in the issuer's
  tenant* — propagations, dependents, notifications, routes, events whose payload contains the relier's
  ids, audit records naming them — and finds nothing. The issuer's own transaction reads no link and
  receives no count; the platform's events carry counts, never identities.
- **Eligibility, condition by condition (§G.1),** each with its own test: a suspended link is not offered
  a re-issuance but *is* told about a revocation; a relier that may no longer rely, one that opted out of
  re-issuance notices, and one whose holder withdrew the consent the reliance rested on are each passed
  over with their reason; and a change to a claim this relier was never disclosed is `NO_CHANGE_IN_SCOPE`.
  Status classes ignore scope and subscription both — a relier may not opt out of being told that what it
  relied on is no longer valid.
- **A deviation, recorded.** §G.1 expects a revoked link to be recorded as `LINK_NOT_ELIGIBLE`. Sprint
  1.7 *de-routes* a link when it ends, so the platform no longer resolves the lineage to it at all: it is
  not a dependent that was passed over, it is not a dependent. That is the stronger privacy property —
  the mapping that would have found it is gone — and `TestALinkThatEndedIsNotADependentAtAll` states it.
- **The notice is minimal (§G.2):** class, sequence numbers, the predecessor's standing, whether a
  successor can be fetched, and the changed claim *names intersected with what this relier was actually
  disclosed*. A test compares the notice's claims against the link's own basis, so a notice can never
  name something the relier was not shown.
- **Supersession (§C.1 rule 3).** A newer propagation retires this dependent's older *unanswered*
  notifications for the same lineage, so a relier that has not acted moves straight to the latest
  credential. An **answered** one is left exactly as it is: what the relier said about its own customer
  is the record, and a later change does not retract it.
- **A clash this batch found in last batch's wiring.** The notice router and the change consumer both
  read the `credential` topic, and the service merged handler maps by assignment — so the change consumer
  silently replaced the router, and no notice would have been routed in a real deployment. Each
  consumer's own tests passed, because the test stack runs them separately. `subscribe` now chains
  handlers per topic, with a test of its own.
- **A window worth keeping.** A holder's withdrawal both withdraws the consent and (through the router's
  cascade, a separate consumer) de-routes the link. The consent condition is what closes the window
  between the two, and its test stays inside that window deliberately — the cross-test hazard that found
  this was another stack's router consuming the shared platform tenant's message first.
- **Mutation checks.** 22, 21 killed. Two found real gaps (an answered notification could be superseded;
  a suspended link could be denied a revocation). One survives: adding `CredentialSuperseded` to the
  status classes changes nothing any test can see, because **no change the system can currently produce
  is non-material** — Phase 1 blocks hold only a subject and document references, so the claims that can
  differ are subject_token and primary_ovd (both material), and `ovd_references` cannot change alone
  (a session fetches one document, its fetch consent being unique per session). That is recorded as a
  test of its own (`TestTheNonMaterialBranchIsNotReachableYet`), which fails the day a provider makes the
  branch reachable, and the drill in batch 7 carries it.
- **Noted for the suite.** One full-suite run failed an unrelated issuance test (`ASSEMBLY_FAILED` after
  two attempts) that passes alone and under `-race`; the shared development database is now under real
  contention. Not reproduced since, and recorded here rather than silently re-run.

**Practical note on Batch 5 (the relier's inbox).**

- **Dispatch is writing the inbox.** Phase 1B's channel is a pull, as notices are, so "dispatched" means
  written where the relier reads it — one transaction per notification, so one relier's ended tenant does
  not hold up another's news. What the propagation does next is read from the notifications themselves
  (§E): while any is waiting it stays open and the sweep tries again; once none is waiting it is
  dispatched if any reached a relier, and `NOTIFICATION_FAILED` if none did. The acknowledgement window
  opens when the news becomes readable, not when it was made, so a relier always has its whole window.
- **§F's self-loop, honoured without a transition.** A further failed attempt on a notification that is
  already retrying raises `attempts` and pushes `available_at`, and is accounted for with
  `applier.AuditIn` — an accountable non-transition, exactly as batch 1 said it would be. The attempt
  budget is configurable (`WithDispatchAttempts`), and when it is spent the notification is `FAILED`.
- **The inbox is read in sequence order** — the lineage's propagation sequence, never arrival time — and
  holds only what has been dispatched. A relier reads its own notices and no others; the lineage is named
  by the relier-scoped handle its link already holds, so two reliers cannot correlate their inboxes.
- **The first read is what delivers it,** and a second read records nothing: when the relier first saw
  the news is part of the record.
- **The acknowledgement is the relier's own statement.** An outcome and the lineage position it now
  stands on. Only `APPLIED` moves `dependent_states`, under `GREATEST`, so nothing can lower what a
  dependent has applied; declining, stopping reliance and rejecting are answers about the notice rather
  than about the customer's position. An answer behind the notice's own position is refused; an answered
  notice stays answered however often it is answered again; and a propagation completes when every
  dependent has answered and not before (proved with two institutions relying on one lineage).
- **Two real gaps this batch found.**
  - A propagation that failed *after* its record was committed — the graph unreadable, a dispatch that
    errored — was never resumed: the redelivered event hit the one-per-source-event rule and returned
    quietly, leaving a propagation nothing would ever finish. It now takes it on from wherever it is, and
    the test drives it through a graph that fails once.
  - `testenv`'s drain helper swallowed handler failures. A worker logs a failure and carries on, which is
    right in a deployment and indistinguishable in a test from work that was never queued. The helper now
    fails the test with the handler's own error, and its worker logs to the test's output. It found the
    next bug within a minute: a propagation that reached no eligible dependent is already complete, and
    dispatch then tried to fail it — every such propagation was logging a handler failure and retrying for
    ever.
- **The development database.** The suite had slowed from minutes to over forty, because the local
  Postgres had accumulated 3.8M outbox rows, 4.7M audit records and 3.9M domain events across hundreds of
  runs. With the product owner's agreement the database was dropped, re-bootstrapped and re-migrated to
  version 35: **the suite is back to two minutes**, and three failures the slowness had been masking
  turned out to be one bug in a helper of mine — `testenv.Sign` drove *every* recent issuance job,
  including other tests', which raced with the test that owned it. It now takes the tenants it is for,
  like every other helper that shares a database.
- **Mutation checks.** 23 + 8 re-runs, 18 killed. Six survive, and five of them are masked by a second
  mechanism rather than untested: the outcome enum and the position's lower bound are also refused by the
  database's own CHECK and by the position-behind-the-notice rule; the not-yet-due filter is duplicated in
  `DispatchDue`; and a second read's illegal transition is deliberately swallowed. The sixth —
  `GREATEST` keeping a dependent from going backwards — and the stale-answer conversion to
  `SUPERSEDED_LOCALLY` are **genuinely not reachable until a notice can expire**: every stale answer today
  was superseded first. Batch 6 adds the expiry sweeper, and both are carried there with a late
  lower-sequence acknowledgement as the case that reaches them.

**Practical note on Batch 6 (retrieval and the ends).**

- **The holder's standing permission is a permission of its own** (§G.3, OD-19), not a flag on the
  disclosure: a different thing is allowed, with a different life. It is drafted beside the disclosure
  when the transfer validates, shown on its own page in the holder's own words, answered in the same
  breath — and a holder who declines it still sends the disclosure. Saying no is recorded as `DENIED`,
  because being asked is itself worth knowing. It is bound to the page the holder read by its own digest,
  granted when the holder is verified, and ended wherever the disclosure ends: withdrawn with the
  reliance, revoked with a failed or cancelled transfer, expired with an expired one. It is never
  consumed — that is what standing means — so migration 000036 exempts it from the
  "consumed names a consumer" rule and gives it its own claim scope.
- **Retrieval is the second of two channels, and there is no third.** `POST
  /api/v1/change-notifications/{id}/retrieve` delivers the successor's claims for exactly the scope the
  permission names, and without the permission answers `UPDATE_CONSENT_REQUIRED` — the relier then asks
  its customer to present the current credential. Every release re-check runs again (the permission still
  standing, the reliance still live, the credential still one that can be relied on, the status fresh
  enough *for this relier's own policy*), plus the lineage-continuity check: the same issuer, a credential
  that supersedes the one this relier holds, later in the lineage. The custody machinery is the transfer
  package's, reused rather than rewritten: migration 000037's `change_deliveries` records what was given,
  under which permission, and the claims are sealed into the relier's own custody.
- **No presentation receipt, honestly.** The delivery carries the issuer's signed credential and its
  receipt, and no presentation receipt or holder-verification summary, because there was no presentation.
  What it rests on is the permission the holder gave when they last presented, and the relier verifies
  the issuer's signature, receipt and lineage for itself.
- **The window closes on its own.** The sweeper expires notices past `ack_due_at`, times the propagation
  out once no dependent can still answer inside one, and the stale report names every dependent that was
  told and has not acted — with where it still stands. `EXPIRED` is not the end of the record: a late
  acknowledgement is accepted and still moves what the dependent stands on, which is what finally made
  batch 5's two carried rules reachable (a late answer *behind* what was applied is recorded as
  `SUPERSEDED_LOCALLY` and lowers nothing).
- **A design tension this batch found, and how it is resolved.** Running every outbox consumer together
  — as a deployment does, and as the test helpers now do — showed §8.4 and §C.3 pulling opposite ways: a
  revocation suspends the relier's link by default, while the re-issuance that follows is supposed to
  offer it the successor. A link the **platform itself** suspended for an upstream revocation is
  therefore still offered the successor, and may collect it: that suspension and that offer are two
  halves of one piece of news, and collecting the successor is how the relier puts it right. A link its
  own relier suspended or revoked is a different matter — that was the relier's decision, and nothing is
  offered into it.
- **Two helper bugs the same change exposed.** `testenv`'s `Follow`, `Propagate` and `Route` were three
  separate workers competing for the issuer's `credential` topic, each stealing the other's messages, so
  tests were passing on a topology no deployment has. They now run one chained consumer set, like the
  service. (`FollowOnly` stays for the one test that must be the first to propagate a hand-off, and says
  why.) A material change also makes *two* pieces of news for one dependent — the revocation and the
  re-issuance, the newer superseding the older — so several tests had to name the notice they meant
  instead of assuming one.
- **The holder sees both permissions.** `Given` and the holder's API now carry the consent type, so a
  holder reading their own history can tell "what you sent" from "your standing permission", and see that
  the second was offered and declined.
- **Mutation checks.** 20, 18 killed. The survivor is the "a successor is not the first of its lineage"
  branch, which **cannot be reached while migration 000034 holds the lineage's order** — a credential that
  names a predecessor is at its place plus one, by database rule — and the code now says so. Six found
  real gaps: lineage continuity had no failing case at all, a superseded notice could still retrieve, an
  open window could be closed early, a propagation could time out with a dependent still inside its
  window, a link the relier itself suspended could still collect, and the standing permission's digest
  binding was untested.
- **A load-sensitive test corrected.** The backoff test asserted "next due is in the future", which the
  full suite could outrun; it now compares the backoff with the attempt it was counted from.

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

**Practical note on Batch 7 (drill, docs, review).**

- **The drill: 92 checks with the real binaries,** `scripts/drills/change.sh`, picking up where the reuse
  drill ends. The holder grants the standing permission on its own page; Bank A records a change, is
  refused a second one while it is open, re-verifies through an ordinary refresh, appends a version,
  revokes the predecessor and issues a successor at the lineage's next place; the platform alone resolves
  the dependents and writes the notice; Bank B reads it, collects the successor, verifies it with
  `trustctl update verify`, acknowledges `APPLIED` and its dependent state follows. Then the ends: a
  relier that never answers (window closed, propagation timed out, late answer still accepted, a stale
  answer lowering nothing) and a withdrawn permission turning the next collection into
  `CONSENT_WITHDRAWN`. Bank A's tenant is searched for any of it and holds nothing.
- **What the drill found that the tests could not.** Five things, and this is why the drill exists:
  1. **The example policy cannot record a change at all** — it configures no `cdd_refresh`, which a
     change re-verifies through. The drill writes that in for its own Bank A rather than changing the
     fixture, because the fixture is the example of a policy and this is the example of a bank that
     records changes.
  2. **A 409 carried the wrong reason.** "Another change is already open" answered with the generic
     `VERSION_MISMATCH`; the design says `CHANGE_IN_PROGRESS`. `fsm.ConflictBecause` now lets a conflict
     carry its own reason, and the superseded-notice conflict uses it too.
  3. **The update's lineage position was read from the signed payload,** which has no such field, so it
     was always zero — and the relier's own continuity check (`--at`) could never pass. The platform now
     states the position on the delivery, while the relier still verifies `supersedes` from the signed
     bytes itself.
  4. **The platform would not release a successor whose status list its own timer had not yet published**
     — correct, and the drill now retries as a relier would.
  5. **Two drill bugs of my own:** a bare `wait_for` exits under `set -e` saying nothing, and a check
     written as `bash -c` cannot see the drill's own helper functions, so it could never pass. Both are
     fixed, and the agent ports are now refused if another drill still holds them.
- **`trustctl update verify` is new,** because `delivery verify` cannot check an update: there is no
  presentation receipt to check. It verifies the signature, the receipt, the claims against their
  commitments, and lineage continuity against what the institution holds — which is exactly what stands
  in for the receipt here.
- **T-KC-12 and T-KC-15.** A presentation in flight when the credential changes fails closed and tells
  the relier nothing it could not have learned before asking. A stop between the successor and the
  propagation loses nothing: the hand-off is in the same outbox as the credential, and the next run
  finds it.
- **Docs as built:** the README's change section and `trustctl update verify`; 12 §34.2's new group H with
  its implementation notes.

## Sprint Review

**Delivered (2026-10-02):** all seven batches, in seven commits — `c6fe65a`, `c662a08`, `f6a12ec`,
`7524e6d`, `bd714aa`, `30f7b9e`, and this one.

- **The sprint goal is met.** A customer's verified information can change after it has been verified,
  signed and relied upon, and the change reaches the institutions that relied on it without a single
  record being rewritten:
  - Bank A records the change, re-verifies what it touches, appends version N+1 and issues a successor
    naming its predecessor at the lineage's next place. Version 1, the old credential's bytes, its
    digest, its signature and every earlier decision are byte-identical afterwards — asserted, not
    asserted-ish.
  - A material change revokes the predecessor as the version is appended; a non-material one would leave
    it true until its successor exists. (That second branch is **not reachable in Phase 1** and says so
    in a test of its own: a block's claims come from stand-in documents, so every claim that can differ
    is a material one.)
  - The platform — never the issuer — resolves the dependents, records every one it considered with its
    reason, and tells the eligible. T-KC-14 looks for any of it in the issuer's tenant and finds nothing.
  - A relier reads its inbox in sequence order, collects the successor where the holder allowed it and is
    refused where they did not, verifies signature, receipt, claims and lineage for itself, and
    acknowledges with an outcome and a position.
  - Sequence numbers decide everything: a stale acknowledgement lowers nothing, a newer change supersedes
    an unanswered older notice, and timestamps order none of it.
  - The window closes on its own, the stale are reported, and a late acknowledgement still counts.
- **Scale.** 37 migrations; 74 API routes; 25 machines in the conformance suite; 48 packages (886 tests)
  and 42 under the dev tag; five process drills — the trust registry (22), issuance (23), the transfer
  (32), reuse (55) and change (92).
- **Mutation checks this sprint.** 109 across the batches: 97 killed. Of the twelve survivors, nine are
  masked by a second mechanism that refuses the same input (a database CHECK, a duplicate filter, command
  dedupe, a deliberate swallow of an illegal transition, the zero value of a policy section), two are
  unreachable by construction (a lineage order the database enforces, a non-material change Phase 1
  cannot produce) and one is a guard for a case the current issuance model cannot create (two credential
  lineages on one block). Every one is written down where the code is, not only here.

**The pass against the design.** Section by section: built, or recorded with a reason.

| Section | Result |
|---|---|
| 18 §A.2 Principles | Built, all five. Nothing is rewritten; ordering is by sequence numbers and never a clock (a database trigger, not a convention); the issuer never learns a dependent; a relier verifies before it applies; the platform resolves, the issuer does not |
| 18 §B.1–B.2 Lineage and dependency graph | Built. `credentials.lineage_seq` with the order enforced by trigger; the dependency graph is the reliance graph, resolved only through the router's mapping |
| 18 §B.3 Data model | Built as five tables (migration 000034), plus `change_deliveries` (000037) for what an update handed over, which §B.3 does not name |
| 18 §C.1 Ordering rules | Built, all four. One open change per block is a partial unique index; a dependent never goes backwards (`GREATEST`); a newer propagation supersedes an unanswered older one |
| 18 §C.2 Routing a second onboarding | **Not built** — it is Phase 1A's duplicate routing plus a reviewer's decision, and the sprint's scope was the change itself. Recorded in the backlog: the `ONBOARDING_REDIRECT` source exists in the schema's CHECK, and nothing produces it yet |
| 18 §C.3 Races | Built and tested: two changes at once, a change before an acknowledgement, a stale acknowledgement, a transfer in flight (T-KC-12), a revocation during re-issuance, duplicate delivery |
| 18 §D States and transitions | Built, row by row, both ways round. One deviation: the design puts `change_id` on the session; the pointer is on the change under `UNIQUE (session_id)` instead |
| 18 §D.3 Material and non-material | Built; the non-material branch is unreachable in Phase 1 and recorded as a test |
| 18 §E Propagation machine | Built, all ten rows. `run_no` for an operator's re-run is **not** built: a failed propagation is terminal and a re-run would be a new propagation, which nothing yet creates — recorded in the backlog |
| 18 §F Notification machine | Built, all nine rows. §F's self-loop on RETRY_PENDING is a counter and a backoff with an audit record rather than a transition, as batch 1 recorded |
| 18 §G.1 Eligibility | Built, condition by condition, each with its own test. Two deviations, both recorded: a de-routed link is not a dependent at all (stronger than the design's `LINK_NOT_ELIGIBLE`), and a link the platform itself suspended for an upstream revocation **is** offered the successor, which is what makes §8.4 and §C.3 both true |
| 18 §G.2 Notice content | Built exactly: class, sequence numbers, predecessor status, claim names intersected with the relier's own disclosed scope, retrievability. `lineage_ref` is the relier-scoped handle the link already holds |
| 18 §G.3 Retrieval | Built, both channels. The standing permission is its own consent, drafted beside the disclosure, shown on its own page, bound by its own digest, never consumed, ending with the reliance |
| 18 §G.4 Applying at the relier | **Partly built.** The relier's acknowledgement and `dependent_states` are built; the relier-side KYC change with source `UPSTREAM_CREDENTIAL_UPDATE` on its *own* block is not — recorded in the backlog, since a relier applying an update to its own block is its own change and its own policy's decision |
| 18 §G.5 Durability and retries | Built: one propagation per source event, resumption of an unfinished one, dispatch retries with backoff and an exhausted end, and T-KC-15 |
| 18 §J Events, API, tests | Built. Every event in the list is emitted; the six routes exist with no seventh; T-KC-01…16 are tests, T-KC-17 is §C.2's and deferred with it |
| 02 §7.3 Versioning and CDD refresh | Unchanged and relied on: the change appends through the same `AppendVersion`, and materiality is the same diff |
| 02 §8.4 Status-notice routing | Unchanged, and now generalised by §E's tracked propagations rather than replaced: both run, and a revocation produces a notice *and* a propagation |
| 04 §14.5 Immutability and re-issuance | Unchanged and relied on: the pipeline already continued a lineage and superseded its predecessor; this sprint only asks it to |
| 10 §30.13 Credential status | Unchanged: SUPERSEDED and REVOKED(MATERIAL_CHANGE) are the same transitions, driven from a change |
| 10 §30.17 Delivery | Followed for the update's own record: a repeat returns the stored copy from the relier's custody rather than opening the issuer's disclosures again |
| 12 §34.2 | Group H added with its implementation notes, and the forbidden list unchanged: there is still no endpoint that lists an issuer's dependents |

## Retrospective

- **Running every consumer together is what found the real bugs.** Three test helpers were three
  competing workers on one topic, which no deployment has; once they were chained, two genuine faults
  surfaced within minutes (a propagation that reached no eligible dependent being "failed", and §8.4
  pulling against §C.3). The lesson is in the helper now, not just in my head.
- **A test helper that swallows a failure is worse than no helper.** The drain helper treated a handler's
  error as "nothing to do", which looked exactly like work that was never queued. It now fails with the
  handler's own error, and found the next bug immediately.
- **Mutation testing earns its keep twice over.** It found a command-id bug that silently deduped a
  legitimate retry, a rule nobody tested (the ineligible-must-say-why constraint), and an index that was
  masking another constraint. It also keeps me honest about what *cannot* be tested: four survivors this
  sprint are recorded as unreachable with the reason, rather than left as a number.
- **The drill is the only thing that reads the system as an operator would.** Five findings this sprint
  came from it alone, including an example policy that cannot do the thing the sprint built and a 409
  whose reason code was useless to a client.
- **The development database needed resetting.** Hundreds of runs had left 3.8M outbox rows, and the
  suite had grown from two minutes to over forty — slow enough that it stopped being run as often as it
  should be, which is how a suite rots. Worth watching for.

## Definition of Done (Sprint 1.8)

- [x] Every batch committed with `verify.sh` green
- [x] The three machines in the conformance suite, each restated from the design in a test
- [x] T-KC-01…16 green, and the change drill committed (92 checks). T-KC-17 belongs to §C.2, which this
      sprint did not build and which is recorded in the backlog
- [x] A reviewed pass against the design before the sprint is called done: 18 §B–§J, 02 §7.3 and §8.4,
      04 §14.5, 10 §30.13 and §30.17, 12 §34.2
- [x] `docs/phase-status.md` and this plan updated as built

## Out of Scope

- The liveness engine adapter and its conformance (P1.12), until the product owner gives the engine's path.
- Webhooks for notifications (Phase 2): the inbox is pulled, as notices are.
- Reliance-based re-issuance and any traversal of the graph (each hop is its own issuer's change, ADR-005).
- The relier's own re-issuance of credentials it issued on the strength of a changed one: by default a
  relier may not issue on reliance at all (04 §14.6).
