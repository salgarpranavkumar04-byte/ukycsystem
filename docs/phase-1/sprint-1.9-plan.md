# Sprint 1.9 Plan — Failure Suite, End-to-End Runs and Gate 1B (P1.13)

_Status: COMPLETE (2026-10-02). Phase 1B, sixth and final sprint. Branch
`feature/phase-1b-sprint-1.9-gate-1b`, stacked on the Sprint 1.8 branch until that merges._

**P1.12 (the liveness engine adapter) is out of Phase 1B entirely.** The product owner decided on
2026-10-02: _"the liveness we will integrate at last."_ It moves to the end of the roadmap, after Phase 6.
Gate 1B is therefore assessed with the labelled stand-in provider as the shipped provider — which is what
every control in the design already assumes, since `provider_class` is carried as evidence and
`UNVALIDATED_MODEL` results are blocked outside dev and test. The two Gate 1B rows that name the adapter
are recorded as **deferred with a phase**, not as passed; see "Gate 1B and the liveness deferral" below.

## Sprint Goal

Phase 1B is finished when the system has been *driven*, not merely unit-tested: when every failure the
design names has a test that fails for the stated reason, when the six flows the design draws have been
run end to end against the real pipeline, when every threat row has been walked against the code that is
supposed to answer it, and when what the documents claim is what the repository does.

By the end of the sprint:

- The four failure paths that were built but never labelled — a scoring engine that errors, a manual
  review that runs out of time, a worker that dies holding a lease, and a provider that answers after
  nobody is listening — are tested under their own identifiers against the outcome the strategy states.
- **F1–F40 is a checked claim, not a table.** A test reads the failure matrix out of the design and
  asserts that every row names a test identifier that exists in the source. A row whose test is missing
  fails the build; a row deliberately out of Phase 1 says so in the matrix itself.
- **E2E-02…07 run the flows the design draws**, in process, against the real domain: reuse at Bank B,
  a compromised issuer key, a holder who is not the holder, a link challenged as false, a material CDD
  change, and a consent withdrawn after delivery. Each asserts the flow's own named assertions, not just
  a happy ending.
- **All 45 TH rows are walked against implemented code** and marked implemented, partial or deferred,
  each with the file and test that justifies the mark. Partial and deferred rows name the phase that
  finishes them. No row is marked implemented on the strength of a design paragraph alone.
- The Phase 1B documents say what the code does. Where they diverge, the document is corrected or the
  divergence is recorded as a decision with its reason.
- `docs/phase-1/gate-1b-record.md` holds the evidence for every checklist item, including the items that
  are deferred and why — ready for the product owner's acceptance.

## Batches

| # | Serves | Batch |
|---|---|---|
| 1 | T-FR-06, 07, 11, 12; F1–F40 | ✅ **The remaining failure paths, and the matrix as a check.** The four unlabelled paths tested under their own ids against the strategy's stated outcome — including the parts that were *not* built, such as F6's alert and F7's block discard. Then `failurematrix`: a test that parses §39 and refuses a row whose named test does not exist |
| 2 | E2E-02, T-GR-01 | ✅ **Reuse at Bank B.** The whole of Sprints 1.5–1.7 in one run: issuance, transfer, holder verification, consent, delivery, Bank B's own reuse onboarding, the reliance link — asserting each of the flow's assertions A–F, materialisation into Bank B's custody, and the issuer's blindness as a search of Bank A's tenant that comes up empty |
| 3 | E2E-03, F21, F22 | ✅ **Key compromise (Flow D).** A credential issued under a key later reported compromised: historical credentials outside the window stay `VALID`, those inside become `SUSPECT` by `log_seq`, reliers are noticed, the successor re-issued under a new key verifies, and a planned rotation changes none of it |
| 4 | E2E-04, E2E-05, F24, F36 | ✅ **Holder mismatch and the false link.** A live holder who does not match the issuer's reference: terminal, no delivery, nothing disclosed, and the lineage throttle. Then a link challenged as false by each of its three triggers — the holder, the relier and the issuer's own revocation — suspended, revoked, and every step of it audited |
| 5 | E2E-06, E2E-07, F30 | ✅ **The material change and the withdrawal.** A CDD refresh that changes something material: new block version, predecessor revoked, the relier noticed and the successor collected. Then a consent withdrawn after delivery: the link to `RETENTION_ONLY`, the notice routed, and the next delivery refused — with the record of what was already delivered left exactly as it was |
| 6 | TH-01…TH-45 | ✅ **The threat walk-through.** Every threat row read against the code that answers it, marked with its evidence. Gaps found here are either closed in this batch or recorded as a risk with a phase. The privacy claims (§41) walked the same way: classification, retention, the disclosure matrix and linkability |
| 7 | Gate 1B | ✅ **Docs as built, the gate record, the review.** Every Phase 1B document reconciled with the code; the full suite, all five drills and the mutation checks run as evidence; `gate-1b-record.md` written with one evidence line per checklist item; sprint review, the pass against the design, and the retrospective |

**Practical notes.**

- **Batch 1 is not a labelling exercise.** Three of the four paths have working machinery and a test that
  exercises it from the inside; what they lack is the *stated outcome*. F6 says `MANUAL_REVIEW` **and an
  alert**; F7 says the session `EXPIRED` **and the block `DISCARDED`**; F11 says a new attempt follows the
  timeout automatically. Each claim is asserted separately, and where the machinery does not actually do
  it, the machinery is what changes.
- **The matrix check reads the design, not a copy of it.** `failurematrix` parses the `| F… |` rows out of
  `13-end-to-end-flows.md` and resolves the last column against test identifiers in the Go source. This
  makes the design file load-bearing: deleting a test or renaming an id breaks the build, and a new
  failure mode cannot be added to the design without a test. Rows that name a phase instead of a test
  (`Phase 0 test`, `Flow D`) are resolved to the flow or suite they point at, and rows that are out of
  scope must say so explicitly rather than be silently absent.
- **The E2E tests are the real pipeline, in process.** They build the service the way `internal/service`
  does, with the stand-in providers and both banks' agents, and drive it through its own API and consumers
  — no shortcut into the domain, no hand-written state. They are `//go:build dev` like the existing E2E
  suite, and they run in `verify.sh`. The drills remain the out-of-process check with real binaries;
  these are the in-process check that runs on every change.
- **Batch 6 is a review, so it may find work.** A threat row that the code does not answer is the point of
  doing it. Anything found is either fixed in the batch or written into
  `17-risk-register-and-quality-assessment.md` with an owner phase — never quietly marked partial.

## Gate 1B and the liveness deferral

Two checklist rows name the liveness adapter:

- _"Liveness adapter passes conformance against the stand-in; engine results always `UNVALIDATED_MODEL`
  and blocked outside dev/test."_
- _"G-02: licence blocker for InsightFace weights recorded; no real biometric data processed."_

With P1.12 deferred to the end of the roadmap, the sprint delivers the half of these that does not need
the engine, and records the half that does:

| Row | Treatment at Gate 1B |
|---|---|
| Adapter conformance | **Deferred to P1.12 (end of roadmap).** The platform side of Provider Contract v1 exists and is tested (Sprint 1.6 batch 6): one challenge, one capture, liveness then 1:1 match, the §18.2 outcome matrix. What is deferred is the HTTP adapter to the real engine and its conformance run |
| `provider_class` labelling and the dev-only block | **Asserted at this gate.** Every evidence record carries its provider class; a stand-in refuses to run outside dev; a non-`VALIDATED` class cannot satisfy a hard gate outside dev. This is tested now because it is what makes the deferral safe |
| G-02 licence blocker | **Recorded now.** The InsightFace weights' non-commercial licence stays a documented deployment blocker in `05-liveness-engine-integration.md`; no real biometric data is processed anywhere in Phase 1B, which is asserted, not asserted-by-absence |

This is a deliberate, recorded deviation from the roadmap's epic order, taken on the product owner's
instruction. It is the only Phase 1B item carried past the gate.


---

## Batch notes

### Batch 1 — the remaining failure paths, and the matrix as a check

**The check came first, and it was right to.** `internal/designcheck` reads the `| F… |` rows out of
§39 and resolves the last column against test identifiers in the source. Run against the repository
as it stood, it named **25 of 40 rows whose test could not be found** — and the first instinct, that
25 failure modes were untested, was wrong. Twenty-three had a test that asserted exactly what the
row claims and had simply never been labelled with its identifier; the whole T-TR series was in that
state, because Sprint 1.6 wrote the behaviour without the ids. Those are now labelled, each in the
doc comment of the test that covers it, so the document's claim is checked rather than asserted.

Three further checks keep the table honest: the rows must run F1..F40 without a gap, so a row cannot
be deleted from the middle unnoticed; every `T-FR-*` the testing strategy's §42 names must appear in
the matrix, so the two documents cannot drift; and a row whose coverage is deliberately not a Go
test in this module must be *recorded* with its reason rather than silently absent — F38 (PostgreSQL
unavailable) is the only one, covered by Phase 0's `/healthz` test.

**Two rows were genuinely untested, and both found real defects.**

**F18, a credential presented after its validity (T-TR-05).** `CREDENTIAL_EXPIRED` existed as a
state, a reason code and a line of code, and nothing had ever reached it. Reaching it meant
confronting why: §14.4 refuses to issue a credential that is already expired, so expiry cannot be
arranged, only waited for — and the shortest life the policy schema admits is a day, while the
verifier will not judge anything on a trust snapshot older than ten minutes. The test gives the
credential a short life through the issuer's *own* rule (§14.4 takes the shortest of the policy's
lifetime and the block's CDD date) and then asks for it on a verifier clock past the window and past
§14.4's sixty-second skew tolerance — still inside the snapshot and status-list bounds, so the only
thing wrong with the presentation is that the credential's life is over. `ValidatorOptions` gained
the clock the verifier has always carried for this purpose, defaulted to `time.Now` and never set by
the gateway.

Worth recording for the threat walk-through in batch 6: because the status list is checked *before*
validity, a stale snapshot makes an expired credential `INCONCLUSIVE` rather than
`CREDENTIAL_EXPIRED`. That is failing closed, and correct, but it means expiry is not a verdict the
platform can give while its own trust data is stale.

**F6, a scoring engine that fails (T-FR-06).** This one found a defect three layers deep. The
intended behaviour held: an engine that errors, panics, runs past its deadline or returns a score
outside its own bounds becomes an ERRORED `ScoreResult` rather than a Go error, the session routes
to `MANUAL_REVIEW` under rule `R3_SCORING_ERRORED`, the `SCORE_ERRORED` audit record is there for an
operator to alert on, and the block stays `PROVISIONAL`. But **§39's stated recovery for F6 — "fix
engine; rescore" — could not be performed**, for two independent reasons:

- `RequestRescore` requires new evidence since the current score. That guard is right: it stops a
  reviewer re-rolling the same evidence until the engine returns a number they prefer. But when the
  *engine* was what failed there is no new evidence, and the customer did nothing wrong.
- Underneath it, `Scorer.RecordIn` and the database's `score_results_input_unique` index both
  deduplicate a result on `(session, input_hash, model_version)`. The index's own comment states the
  assumption: "the same input scored by the same model is the same result". That is true of a score
  and of a `MISSING_FEATURE`; it is false of `ENGINE_FAILED` and `TIMEOUT`, which describe the
  engine at a moment and not the input. So even with the guard relaxed, the broken engine's verdict
  stayed the permanent answer for that input.

The fix is the distinction the code was missing: `scoring.EngineFaultReasons()` names the three
reasons that are *not* a function of the input. Those are idempotent on the command alone — a
redelivered message still writes nothing new — while a genuinely new attempt may record a different
result. Migration `000038` narrows the unique index to match; its down migration refuses rather than
choosing which of two results to discard, and says so with a clear message. Both halves are
asserted, in the scoring store and through the orchestrator.

The session was never *stuck*: a reviewer could always have resolved it by hand. What was broken was
the automated path back, for a failure that was not the customer's.

**Evidence.** `verify.sh` green: 892 + 42 tests (from 886 + 42). Seven mutants aimed at this batch's
decisions — removing the engine-fault exclusion, dropping the replay clause, shrinking
`EngineFaultReasons`, widening the re-score exemption to any ERRORED result, removing it entirely,
and making the validator ignore its clock — all seven killed. The migration was mutated in the live
database by restoring §000011's index definition: **Postgres itself refused it**, naming the
duplicated input, which is the same refusal the down migration raises. That rollback attempt also
showed something worth knowing: a down migration that deliberately refuses leaves golang-migrate's
version marked *dirty* even though the schema is untouched, so the recovery is
`migrate force -version 38`. Recorded in the migration.


### Batch 2 — reuse at Bank B (E2E-02)

**The row said "all assertions A–F" and the package never said what A–F were.** They are now written
out in [`15 §42.12.1`](15-testing-strategy.md#42121-e2e-02-assertions-af), six things the flow must
*establish* rather than six states it must pass through, derived from §37, §38 and the Gate 1B
checklist. The test asserts each under its own letter, so a failure names which promise broke.

The HTTP surface of this path is already driven out of process by `transfer.sh` and `reuse.sh` with
real binaries. This test's reason to exist is that those are run by hand: it puts the whole flow —
issuance, presentation, consent, one capture, authorization, delivery, Bank B's own reuse onboarding
and the link — into `verify.sh`, so a change that breaks any part of it fails on the commit that
makes it.

**Proving the assertions bite.** Six mutants were aimed at it. The first two — a verifier that
cannot read a status list, a match computed over its own capture — were killed, but *by the flow
collapsing before the assertions ran*, which proves only that the path is connected. Four more were
written to let the flow complete and break exactly one letter:

| Mutant | Outcome |
|---|---|
| The delivery carries the credential without its transparency receipt | Killed by **A**: `INVALID [RECEIPT_MISSING]` |
| The delivery carries a credential signature that is not the issuer's | Killed by **A**: `INVALID [SIGNATURE_INVALID]` |
| Each finding is bound to a capture of its own | Killed by **C**, naming the two capture ids |
| Every claim the credential carries is disclosable, not only those asked for | **Survived** |

**The survivor is the batch's real finding, and it is not a test problem.** `sessionClaims` builds a
block from `ovd.Claims` — document type, subject token, document number, issue and expiry dates, a
photo digest — which carries **no name and no date of birth**. So every Phase 1B credential carries
exactly one disclosable claim, however many `portable_claims` the policy permits. Over-disclosure was
undetectable because there has never been anything to withhold.

The selective-disclosure machinery is all there and unit-tested: per-claim salted commitments,
per-claim assurance, the requested-claims intersection in `disclosable`, human text for `legal_name`
in the relier's consent page, and `assemble.go` already mapping `legal_name` and `date_of_birth` into
a credential. The only missing link is upstream — the signed-document stand-in does not produce
them. **§37's minimality and the Gate 1B disclosure claim therefore rest on unit tests alone**, which
is recorded as **R-23** rather than papered over.

Assertion D is written so the gap cannot persist quietly: it asserts the claim set is a single claim
and fails, with instructions, the day a credential carries more. That is the day minimal disclosure
becomes testable and should be tested. Extending the stand-in is a decision for the product owner —
it is a small change through an existing path, but it touches signed document fixtures and the
drills' catalogue, and the mock ecosystem is Phase 4.

**E and F were not mutated.** F is asserted as data — no event, audit record, notice, link,
consent, delivery or transfer row in the issuer's tenant names the relier, searched as text so a name
buried in a payload is found too — and the enumeration half is asserted where it belongs, in the
forbidden-endpoint check and the BOLA suite, rather than twice. A mutant for either would have had to
invent a leak rather than invert a decision, which proves less than the assertion already does.

**Evidence.** `verify.sh` green: 892 + 43 (from 892 + 42). Both banks' and the platform's audit
chains verify after the run.


### Batch 3 — key compromise (E2E-03, Flow D)

The point of recording *when* a key went bad is that it divides what the key signed in two. A bank
that relied on a credential last year did nothing wrong, and treating every compromise as an
avalanche would make the window pointless. So the test issues two credentials under one key, puts the
window between them, and checks that the line holds in all three places it has to: the verifier's
verdict, the reliance the platform suspends, and the notice each relier is sent.

**What the run established.** The earlier credential verifies `VALID` before, during and after the
incident — including after a revocation, an emergency registration, an activation and two
checkpoints. The later one becomes `INVALID (COMPROMISE_WINDOW)`. Only the later reliance is
suspended; the earlier link stays `ACTIVE`. Bank A then issues under a fresh key and that credential
verifies, signed by the new key and not the old one.

**Two things the design said and the run made concrete.**

- **A compromised key cannot vouch for its successor.** The first attempt at recovery registered a
  replacement with a continuity signature from the key being replaced, as an ordinary rotation does,
  and the registry refused it: `CONTINUITY_SIGNATURE_INVALID`. That is correct and worth having in
  the test — continuity from a key somebody else may hold is worth nothing — and it is precisely why
  Flow D calls this an *emergency* registration standing on proof of possession and the admin
  co-signature alone, with a governance delay modelled against it (§26.2). The refusal is now
  asserted, through a new `testenv.TryRegisterKey` that returns the registry's error instead of
  ending the test.
- **Both reliers are told, each with its own class.** The first draft asserted that only the suspect
  link gets a notice. It does not, and should not: every reliance on that issuer is told, and the
  notice carries `IN_SUSPECT_WINDOW` or `OUTSIDE_SUSPECT_WINDOW` so the relier can tell "yours is in
  question" from "yours is not" — while only the first is acted on. The test now asserts both
  classes, which is a stronger statement than the one it started with.

**Mutation.** Three mutants on the window and notice rules, all killed — and E2E-03 killed the two
window mutants itself (ignoring the window entirely, and moving the boundary from `>=` to `>`),
rather than leaning on the unit test that also catches them. The third, announcing an orderly
retirement as a compromise, survived E2E-03 and is killed by `TestOnlyACompromiseConcernsReliers`;
recorded here because the scope of a sweep is part of what a kill means.

**Evidence.** `verify.sh` green: 892 + 44.


### Batch 4 — the holder mismatch and the false link (E2E-04, E2E-05)

**E2E-04 is the attack the single-capture design exists to stop.** The credential is genuine and
unrevoked, the person at the camera is really there and really alive, and they are simply not the
person the credential is about — a phished share code, or one handed over under pressure. The run
asserts liveness `PASS` and holder match `FAIL` on *one* capture, because only that pairing
distinguishes a live impostor from a photograph; then that no authorization, delivery, delivered
claim or reliance exists; that the consent is spent rather than left open for a second attempt to
ride on; and that **the credential is untouched**, because the person it belongs to did nothing
wrong.

The relier is told exactly `NOT_COMPLETED / HOLDER_VERIFICATION_NOT_PASSED` — the same words it gets
for a holder who walked away — and is not told the credential was good, that the person was live, or
that the face did not match. Any of those would turn a failed presentation into a probing oracle.
Then five failures close the lineage, each a whole fresh presentation, because the throttle is on the
lineage and not on a session an attacker controls; and the lock still does not change the
credential's status.

**E2E-05 found a real gap in Flow F's first trigger.** A holder challenging a reliance suspended the
link correctly — and told the relier nothing. The relier could discover it only by looking. Since the
suspension lands in the relier's own tenant and the notice table was already there, this is now
written in the same unit as the suspension: `RELIANCE_CHALLENGED_BY_HOLDER` with class
`HOLDER_CHALLENGE`, sourced from the suspension's own event so a replayed challenge writes one notice
rather than two. The issuer is still told nothing. Recorded in [`02 §8.4`](02-identity-blocks-and-reliance-graph.md)
as the one notice that does not come from an upstream event.

**Flow F's third trigger does not exist, and is recorded rather than simulated (R-24).** Evidence can
be `INVALIDATED` as a state, but nothing invokes it: no operation invalidates a finding and nothing
consumes the event. So when a provider is found spoofable there is no path from that discovery to the
reliances whose basis consumed the finding — although `reliance_link_basis` names every evidence id
and the query is trivial. The machine's own doc already states the intended behaviour ("opens review
tasks for whatever consumed it… not a cascade"), so what is missing is the operation and the review
task. E2E-05's claim in the strategy is corrected to the two triggers that exist.

**The history is asserted as a sequence, not a count.** The first draft counted link events and
guessed five; there are four, and a count would have passed for the wrong reasons. Each link's
events are now matched exactly — `ACTIVE→SUSPENDED CHALLENGED HOLDER`, `SUSPENDED→ACTIVE CHALLENGED
RELIER`, `ACTIVE→SUSPENDED UPSTREAM_REVOKED SERVICE`, `SUSPENDED→REVOKED FALSE_LINK_CONFIRMED
RELIER` — which pins the actor kind of every step as well as the reason.

**Mutation.** Four mutants, all killed, and E2E-04 and E2E-05 each killed theirs directly: a
challenge that tells the relier nothing, a notice written outside the suspension's unit so a replay
writes two, a holder able to challenge any link rather than their own lineage's, and a lineage
throttle that never closes.

**Evidence.** `verify.sh` green: 892 + 46.


### Batch 5 — the material change and the withdrawal (E2E-06, E2E-07)

These two are the same machinery pointed in opposite directions, which is why they belong in one
batch: one makes news reach a relier, the other makes it stop.

**E2E-06.** The hard part of a change is not issuing a new credential — it is that the old one was
*true* when it was issued and Bank B made a real decision on it, and neither fact may be edited. So
the run captures the predecessor's signed bytes and Bank B's decision *before* the change and
compares after: the predecessor's bytes are the same bytes, and the decision still says what it said.
Between those two reads, Bank A appends a block version, revokes the predecessor because the change
was material, and issues a successor one place further along the lineage; the platform works out who
relied; Bank B collects the successor under the holder's standing permission, **verifies it itself**
(signature, receipt, and that it names a predecessor at all), acknowledges `APPLIED`, and is recorded
at the successor's position. Bank A's audit trail names neither the relier nor the link.

**E2E-07 asserts both halves of what withdrawal means**, because either alone would be the wrong
promise. What is already delivered cannot be unsent, and pretending otherwise would be a lie: Bank
B's delivered claims are still there, in Bank B's custody, under Bank B's key. What withdrawal *does*
mean is that the reliance stops — `RETENTION_ONLY` with a retention date, de-routed, and Bank B told.
Then the issuer changes the customer's details and re-issues, and **nothing reaches Bank B**.

**One assertion was written against the design and corrected to the as-built behaviour.** The first
draft expected the propagation to record the withdrawn reliance as a dependent it had passed over,
with a reason. It does not: withdrawal removes the link from the routing table the platform resolves
a lineage through, so it is not a dependent that was skipped — it is not a dependent at all. Sprint
1.8 recorded that deviation deliberately as the stronger property (§G.1), and the test now asserts
it: no dependent row, no active route. What makes the silence accountable is the link's own history
and the notice Bank B received, which are asserted too — the reliance ended for a stated reason, on
the record, in the relier's own tenant.

**Mutation.** One mutant aimed at the property these two tests are really about — a withdrawn
reliance keeping its routing, so updates still reach it — killed by E2E-07 and E2E-05 together. The
change-propagation internals under test here were swept with 109 mutants in Sprint 1.8; this batch
adds the end-to-end path over them rather than re-testing them, and the sweep is scoped accordingly.


### Batch 6 — the threat walk-through (TH-01…TH-45)

Every one of the 45 threat rows is now read against the code that is supposed to answer it and marked
in [`14 §40.4`](14-threat-and-privacy-model.md), with the file or test that justifies the mark. The
rule the walk followed: **no row is marked implemented on the strength of a design paragraph**, and a
control whose evidence is labelled `STAND_IN` is a control in form only, so it is `PARTIAL`.

**31 implemented, 14 partial, none silently deferred.** Every partial row names what is missing and
the phase that finishes it.

**Two rows the walk-through changed.** TH-01 (fake identity) and TH-19 (malicious issuer) read as
implemented in the design and are partial as built — the customer-upload review path went to Phase 4
by product-owner decision, and nothing detects an issuer revoking at abusive scale. Both are marked
and noted rather than left to read as done.

**TH-04 and TH-05 are why this phase's output is not a production system**, and always were: a
challenge-bound capture, a server nonce, an on-screen code, timing and duplicate-digest rejection are
all built and tested, and there is no validated presentation-attack detection behind them. `HG-PROV`
refusing a `STAND_IN` or `UNVALIDATED_MODEL` finding outside dev is what makes that deferral safe
rather than silent, so it is asserted at this gate even though the adapter is not.

**The walk-through is checked, not just written.** `designcheck/threatwalk_test.go` fails if a threat
has no mark, if a mark names a threat that does not exist, if a row is marked twice, if a `PARTIAL` or
`DEFERRED` row names no phase, or if a test the walk-through cites has been renamed away. Both checks
were verified by breaking them: removing TH-22's row and renaming a cited test each produced the
intended failure.

**The privacy claims were walked the same way**, and §41.7 was the one that did not hold. The
retention *mechanism* is built and tested — purge by key destruction, legal hold, the `PURGE_PENDING`
retry, the reliance retention date — but `retain_rejected` and `retention_period`, which the schedule
names, **are not configuration that exists**: no policy key, no scheduler. §44.2 already defers the
retention scheduler to Phase 2; §41.7 now says so rather than reading as behaviour. §41.6's biometric
rules hold in full, and §41.5's accepted linkability risks are restated as still accepted and still
unmitigated — because an accepted risk that stops being restated stops being accepted and starts
being forgotten.


### Batch 7 — docs as built, the gate record, the review

[`gate-1b-record.md`](gate-1b-record.md) states, item by item, what the evidence is and what is
missing: **eleven items, nine met, one partial by an explicit decision, and the product owner's
acceptance outstanding.** It also lists what is open and why, so nothing has to be discovered later.

Documents corrected to as-built in this sprint, each because the code and the document disagreed:

| Document | Correction |
|---|---|
| `13 §39` | The failure matrix is now a checked claim: a row whose named test does not exist breaks the build |
| `15 §42.12.1` | E2E-02's assertions A–F **defined**. The row had referenced them from the start and the package never said what they were |
| `15 §42.12` | E2E-05's claim reduced from "three triggers" to the two that exist, pointing at R-24 for the third |
| `02 §8.4` | The holder-challenge notice recorded as the one notice that does not come from an upstream event |
| `10 §30.18` | The engine-fault exception to the score result's natural key, with its reasoning and the migration that enforces it |
| `09` | Cross-reference to the above, where `input_hash` is described as the natural key |
| `14 §40.4` | The whole threat walk-through — new |
| `14 §41.7` | Says plainly that the retention schedule is intended defaults, not behaviour |
| `17` | R-23 (minimal disclosure unverified end to end) and R-24 (Flow F's third trigger) |

## Sprint Review

**The sprint's job was to find out whether the documents were true.** They mostly were. Where they
were not, the gap was usually not a missing feature but a claim nobody could check — which is the
failure mode a test-and-review sprint exists to catch.

What it found, in order of how much it mattered:

1. **A broken scoring engine's verdict was permanent for that input.** Both `Scorer.RecordIn` and the
   database's unique index deduplicated a result on the input hash, which is right for a score and
   wrong for `ENGINE_FAILED` — so §39's own recovery for F6 could not be performed. Fixed at the
   source, with migration 000038 and the distinction written into `10 §30.18`.
2. **Minimal disclosure has never been demonstrated.** No Phase 1B credential can carry more than one
   claim, so the requested-claims intersection has never had anything to withhold. The machinery is
   built; the evidence is unit tests only (R-23).
3. **A holder's challenge told the relier nothing.** The link was suspended in the relier's own
   tenant and no notice was written, so a relier could stop being able to rely on a link and find out
   only by looking. Built.
4. **Flow F's third trigger does not exist** — evidence has an `INVALIDATED` state nothing invokes
   (R-24).
5. **A credential presented after its validity had never been tested**, because expiry cannot be
   arranged and the shortest policy lifetime is a day. Now tested on the verifier's own clock.
6. **Two threat rows read as implemented and were partial** (TH-01, TH-19).
7. **§41.7's retention schedule names configuration that does not exist.**

**Three things about the method earned their place.** Making the documents load-bearing found items 1,
2 and 5 — the matrix check named 25 unresolved rows in its first run, and two of them were real.
Mutating *production* code against the new E2E tests found item 2, which no amount of reading would
have: the test passed, and the mutant proved it was passing for the wrong reason. And writing each
assertion against what the design *claims* rather than what the code does found items 3, 4, 6 and 7 —
four times an assertion failed, and four times the question "is the test wrong or is the system
wrong?" had to be answered honestly rather than by adjusting the test.

It was answered both ways. Twice the system was wrong and was changed (the score dedupe, the
challenge notice). Four times the test was wrong and the behaviour was better than the design: a
compromise notices every relier with its own class rather than only the suspect one; a de-routed
reliance is not a dependent at all rather than one passed over; the lineage cap is five, not three;
and there are four link events, not five. Each of those corrections made the assertion stronger than
the one it replaced.

## Retrospective

- **What went well.** Checking documents mechanically is cheap and finds things reading does not. Two
  tests — the failure matrix and the threat walk-through — now fail the build when a document's claim
  about the code stops being true, which is the only way those claims survive a year of changes.
- **What went well.** Mutating production code against a new end-to-end test, rather than against the
  unit tests, is what distinguishes "the flow is connected" from "the assertion means something". The
  first two mutants in batch 2 were killed by the flow collapsing, which proved nothing; the ones
  that mattered were the four written to let the flow complete.
- **What to change.** `verify.sh` has grown past ten minutes and the E2E suite is the reason — each
  test drives a whole multi-bank flow with real crypto. Before Phase 2 it is worth splitting the dev
  suite so a batch can be checked in under a minute and the full run saved for the commit.
- **What to change.** Four assertions in this sprint were written from the design and corrected to
  the as-built behaviour. That is the process working, but each cost a cycle. Reading the relevant
  sprint plan's design-pass table *first* would have caught at least two of them — the de-routing
  deviation was recorded in Sprint 1.8 and I asserted against the design anyway.
- **Carried into Phase 2.** R-23 (extend the stand-in so minimal disclosure can be shown, or accept
  unit-test evidence), R-24 (evidence invalidation and its review task), §41.7's retention
  configuration, TH-14's institution-held approval, TH-16's governance quorum, TH-17's epoch KEKs,
  TH-19's abusive-revocation detection, TH-21's reviewer read quotas, and splitting the test suite.

### The drills, and what running them found

The Definition of Done claimed all five drills green, so they were run rather than assumed — and one
failed. **The reuse drill's check that the holder's consent history names the link their credential
produced had been broken since Sprint 1.8, and nobody had noticed because the drill was not re-run
in that sprint.**

The cause is not a defect. Sprint 1.8 added the standing `UPDATE_DELIVERY` permission, drafted
*beside* the disclosure consent (§G.3), so a presentation now leaves **two** consent rows for one
transfer. The history orders by consent id descending, so the newest sorts first — and that is the
standing permission, which has no reliance resting on it and therefore no link. The drill was reading
`consents[0]`.

The behaviour is right: a holder should see both things they were asked about, and should be able to
see that the standing permission is not tied to a reliance. The *drill* was stale. It now selects by
`type` rather than by position, and gained two checks it never had — that the standing permission
appears in the holder's own history, and that it names no link. The reuse drill is 57 checks, up from
55.

**Worth carrying forward:** a drill that is not re-run is a test that has stopped running. Sprint
1.8 added a consent row to a shared projection and re-ran only the drill it was writing. The cheap
guard is to run all five drills in the batch that closes a sprint, which is now what the Definition
of Done requires rather than suggests.

## Definition of Done

- [x] Remaining failure paths tested under their own identifiers (T-FR-06, 07, 11, 12)
- [x] F1–F40 covered, and the coverage checked by a test rather than asserted by a table
- [x] E2E-02…07 built and green, each asserting the flow's own named claims
- [x] All 45 threat rows marked against the code, with a test that keeps them marked
- [x] Privacy claims (§41) walked; divergences corrected in the document
- [x] Phase 1B documents corrected to as-built; every deviation recorded with its reason
- [x] `gate-1b-record.md` written with one evidence line per checklist item, and what is open
- [x] `verify.sh` green (894 + 48); all five drills green: trust-registry 25, issuance 23,
      transfer 32, reuse **57**, change 92
- [ ] **Product owner's explicit acceptance of Gate 1B** — the one item this sprint cannot close itself
