# Sprint 1.6 Plan — Holder Channel, Consent and the Credential Transfer (P1.9, P1.10)

_Status: IN PROGRESS (started 2026-09-19). Phase 1B, third sprint. Builds on Sprint 1.5 (issuance, status
lists, the isolated verifier), branch `feature/phase-1b-sprint-1.6-transfer`, stacked on the Sprint 1.5
branch until that merges._

## Sprint Goal

A customer of Bank A can present Bank A's credential to Bank B, and Bank B receives the consented claims
without either bank learning more than the design allows. By the end of the sprint:

- Bank B asks for claims with a purpose and a nonce, and no holder identifier. The customer engages with a
  request code and selects Bank A's credential with a share code Bank A issued in its own channel.
  - Bank A never learns which relier the code was used with.
  - Bank B sees only `IN_PROGRESS` / `NOT_COMPLETED` until the holder is verified.
- The credential is verified, and then validated, before anything else is collected:
  - its signature and receipt by the isolated verifier, over the registry snapshot;
  - its status from the anchored list, its time window and its assurance.
- The holder confirms platform-rendered consent. One challenge-bound capture then yields liveness and 1:1
  holder-match evidence against Bank A's enrolled reference. Consent is `GRANTED` in the same transaction as
  `HOLDER_VERIFIED`.
- Bank B's pre-disclosure policy accepts. Re-checks pass. An authorization is issued with a presentation
  receipt addressed to Bank B, and the claims are materialised into Bank B's custody, re-checked again at
  release.
- Every terminal in the transfer machine is reachable and tested, and the relying party's projection is
  no status oracle.

## Batches

| # | Serves | Batch |
|---|---|---|
| 1 | T-SM (transfer FSMs), I5 | ✅ **Foundations.** The machines: Credential Transfer Session (§30.14), Single-Use Token (§30.21) for request codes, share codes and capture challenges, Authorization (§30.16), Delivery (§30.17), and Consent's `TRANSFER_DISCLOSURE` rows (§30.15). Migration: `credential_transfer_sessions`, `request_codes`, `share_codes`, `capture_challenges`, `authorizations`, `deliveries`, and the consent artefact columns; holder sessions, delivered claims and lineage throttles land with the batches that use them. All in the conformance suite |
| 2 | Gate 1B item 4 (minimum of P1.12) | ✅ **Stand-in holder enrollment.** When a holder gives `BIOMETRIC_REUSE_ENROLLMENT` consent at initial KYC, the onboarding orchestrator has the stand-in extract a template from the live capture that passed liveness and identity match, and enrolls it through `References.Enroll` before the block activates. Issuance binds a credential whenever its block has an ACTIVE reference. Dev stand-in only: the engine adapter, contract files and conformance stay in P1.12 |
| 3 | T-CN, T-TR-20 (part), EP1–EP2 | ✅ **Codes and holder sessions.** Bank B's request (`POST /credential-transfer-sessions`: `can_rely`, catalogued purpose, a 128-bit `rp_nonce` it has not used, no holder identifier) with a request code. Bank A's share code (`POST /credentials/{id}/share-codes`). Request-code redemption opens a cookie-bound holder session. Share-code redemption selects the credential: bound, not throttled, and recorded in Bank A's chain without the relier. Codes are stored hashed, answer a uniform 404, count attempts and are rate-limited (fail-closed). The projection, cancellation and expiry sweeps |
| 4 | T-TR-04, -05, -06, -10, -11; HG-CRED-*, HG-ENV, HG-ASSURANCE | ✅ **Validation.** The transfer worker runs the isolated verifier over a snapshot read through the `ukyc_verifier` role, then evaluates status from the anchored list, validity and assurance. It records `CREDENTIAL_AUTHENTICITY` and `CREDENTIAL_VALIDITY` evidence. UNKNOWN is retried three times over at least two minutes, then `INCONCLUSIVE`. On success the consent artefact is `REQUESTED` |
| 5 | T-CN-01, -06, T-TR-01, -15 | ✅ **Consent and the holder page.** Platform catalogues for purposes and consent text; the rendered text and its digest; capture, decline and revocation before authorization. A minimal development holder page on the platform origin, with the §24.6 headers and an anti-CSRF token |
| 6 | T-TR-02, -03, -09, -12, -13, -14, -22 (throttle); T-CN-02; HG-CAPTURE, HG-LIVE-PRES, HG-HOLDER | ✅ **Holder verification.** A single-use challenge embedding the consent artefact's digest; a capture bound to it (digest, duration, no duplicate). Stand-in presentation liveness first; then, only on PASS, a 1:1 match against the reference, unwrapped under `HOLDER_MATCH`. The outcome matrix (§18.2), three attempts, and the lineage throttle. `HOLDER_VERIFIED` and consent `GRANTED` in one unit |
| 7 | T-TR-07, -17; HG-ISSUER-TRUST, HG-RELIANCE-BASIS | ✅ **Pre-disclosure and authorization.** The policy's `relying` section (accepted issuers per purpose, allowed provider classes, reliance basis refused, status freshness). A `PRE_DISCLOSURE` decision. The §15.7 re-checks. A presentation receipt signed by the trust agent's root-certified `presentation_binding` key (its own agent schema). Authorization `ISSUED`, consent `CONSUMED` and evidence consumed, in one unit |
| 8 | T-TR-08, -16, -18, -21; EP6 | ✅ **Delivery.** A delivery made `AVAILABLE`. Retrieval re-checks at release, unwraps only the disclosed claims under `MATERIALIZATION`, and re-encrypts them under Bank B's `pii` KEK; a repeat retrieval returns the stored copy. Withdrawal after consumption revokes the delivery and invalidates the authorization. Credential status changes, key compromise and institution suspension invalidate open authorizations (carried from Sprint 1.5). Expiry sweeps |
| 9 | T-AZ-03, T-AZ-04, T-TR-20, T-TR-23, T-CA-01…04 | ✅ **API and security.** Groups D, E and F in the contract and the routes table; holder scopes; the BOLA suite; the projection over every terminal; issuer blindness across events, audit and records; cache and Valkey failure behaviour |
| 10 | Gate 1B items 4–5 | ✅ **Drill, docs, review.** A committed drill with the real binaries: Bank A issues a bound credential; Bank B requests; the holder selects, consents and is verified; Bank B retrieves and checks the presentation receipt and commitments. Also: a mismatching presenter, a revocation mid-flow, and a replay. Mutation checks. Docs as built. The pass against the design, including other machines' effects on the new aggregates, before the sprint is called done |

**Practical note on Batch 1 (foundations).**

- **Machines.** 21 are now in the conformance suite:
  - the transfer (26 states, 28 triggers);
  - request codes, share codes and capture challenges, each §30.21 from one constructor;
  - the authorization and the delivery;
  - consent, with its transfer rows. `GRANTED` is declared re-enterable, so onboarding consents are
    still created `GRANTED` and a transfer consent reaches it from `CAPTURED`. That closes the Phase 1A
    carry note without a new kernel rule.
  - Each is restated by hand from the design in a test, including who may move it: the relier can only
    ask and cancel, the holder only engage, select, consent, ask for a challenge and cancel, and the
    issuer nothing.
- **Deviations, recorded.**
  - One package, `internal/domain/transfer`, holds the transfer, its tokens, authorization and
    delivery. They change together in single units; separate packages would import each other.
  - The transfer's event names differ from §30.14's where the consent or the delivery changes in the
    same unit and already emits that name (`TransferConsentCaptured`, `TransferDeliveryPending`). An
    event name belongs to one aggregate, as in Sprint 1.5.
  - §30.14's retry row is two self-loops: the service records an UNKNOWN attempt, and the holder asks
    for a new challenge.
- **Migration 000025.**
  - `credential_transfer_sessions`: what was requested, and whom for, is immutable; a relier's nonce is
    used once; past selection a credential is named and stays selected.
  - `request_codes` and `share_codes` keep only keyed digests: of the 128-bit form, and of the secret
    part of the 10-character human form, found by a 4-character locator so wrong guesses count against
    that code. A share code names its credential and no transfer; a test pins its columns, so the
    issuer's records cannot say which relier a code went to.
  - `capture_challenges` embed the consent artefact's digest. A capture's digest answers one challenge
    ever, and a transfer has one live challenge. Only the presentation context is built; initial-KYC
    challenges are not.
  - `consents` gains the transfer artefact (JCS) and its digest, the transfer binding, and capture,
    denial and withdrawal times. A transfer consent's grant is written once, from `CAPTURED`. The
    onboarding types can never take the transfer's states.
  - `authorizations` (terms immutable) and `deliveries`.
  - Holder sessions, delivered claims, lineage throttles and the evidence changes arrive with the
    batches that use them, not here.
- **Tests.** Design restatements for all six machines and consent; schema tests for every trigger and
  constraint above. A `testenv.Issued` helper issues a credential for later batches.
- **Mutation checks.** Twelve against the migration's rules, all caught.
  - **A harness defect, and what it did.** Two mutations let a test insert a row the down migration's
    constraints then refused. The harness restored the file only after migrating back down, so it left
    those two mutations in the migration file, and one of them was applied to the development database.
  - Found by checking the installed constraints. Both lines were restored, every mutation pattern was
    checked absent from the file, the junk rows were removed, the schema was rebuilt and re-tested, and
    the four affected mutations were rerun.
  - The harness now restores the file before any migration and clears rows a mutation let in.

**Practical note on Batch 2 (stand-in holder enrollment).**

- **The contract.** `biometricref.TemplateExtractor` derives a template from a capture that passed
  liveness and identity match at initial KYC. `ErrNoTemplate` is an outcome (nothing to enroll), not an
  outage. The development stand-in implements it: a fixture's template names the fixture and carries its
  liveness quality. There is no face in it, and it is sealed like any template. The gateway has no
  extractor outside dev until P1.12.
- **The orchestrator.** Just before an initial session's block activates, it enrolls the holder's
  reference if the holder gave current `BIOMETRIC_REUSE_ENROLLMENT` consent. The reference comes from the
  capture whose liveness and identity match both passed, and activates with the block.
  - Enrollment is the holder's option, not a condition of onboarding. No consent, no template, or a
    template below the quality minimum each leaves the block to activate unbound, and its credentials
    unpresentable.
  - An extractor that cannot be reached is an error: the step is retried, rather than the option being
    silently lost.
- **Binding.** Assembly already binds a credential to its block's ACTIVE reference whenever there is
  one, so no policy change was needed. The development policy keeps `require_holder_binding: false`, and
  the existing unbound flows and drills are unchanged.
- **Tests.**
  - Enrollment from the verified capture, sealed and activated with the block.
  - No reference without consent, with no template, or below the quality minimum.
  - An unreachable extractor holds the session (`testenv.TryEnrolled`, `DriveErr`).
  - A bound credential through the whole path, with nothing written by hand.
  - The stand-in extractor, which refuses to run outside dev.
  - The end-to-end issuance test now enrolls through the real development wiring and checks the
    credential is bound.
- **Mutation checks.** Eight. Seven were caught. The survivor was a subtype check inside `enroll` that
  repeated its only call site and the database's own admissibility rule, so it was removed.

**Practical note on Batch 3a (codes and holder sessions: the domain).** Batch 3 is two commits: 3a, the
domain; 3b, the API.

- **Codes.** Each code is two independent secrets that redeem it once:
  - 128 bits as a QR payload;
  - a 10-character human form in Crockford's base32: a 4-character locator and a 6-character secret, read
    forgivingly (case, hyphens and spaces ignored; I and L read as 1, O as 0).
  - Only keyed digests are stored, under the index key, with the code's kind mixed in, so a share code's
    text never redeems as a request code.
  - Every failure to redeem (unknown, wrong, used, expired, revoked, or a transfer past the step) is one
    `NOT_FOUND`. Wrong secrets under a real locator count against that code, and the fifth ends it.
- **Requests (EP1).** Bank B asks with a catalogued purpose, distinct portable claim names, a minimum
  assurance and a 128-bit nonce it has never used, and names no holder. Only an ACTIVE institution with
  `can_rely` may ask. Link-only requests ask for nothing, and only they use `LINK_EXISTING_RELATIONSHIP`.
- **Share codes.** For the issuer's own ACTIVE credential only, for 10 minutes.
- **Holder sessions (migration 000026).**
  - Redeeming the request code opens one: a 256-bit token, kept as SHA-256, bound to its transfer.
  - Its scope only grows. It idles out after 30 minutes and never outlives the transfer.
  - Cancelling or expiring the transfer ends it.
- **Selection (EP2).** The share code selects its credential if the issuer may still issue and the
  credential is bound to a holder; an unbound credential is `CREDENTIAL_NOT_PRESENTABLE`, and its code is
  left unused. Redemptions per credential are limited to 10 an hour. The issuer's chain records the
  redemption with an anonymous holder actor and nothing of the transfer; a test reads every event and
  audit record the issuer holds for the code.
- **Projections.** The relier's view is §15.6, found only by its own institution. Before the holder is
  verified it is `IN_PROGRESS` or `NOT_COMPLETED`, and a credential that failed reads exactly like a
  holder who stopped. The holder's view is exact.
- **Cancellation and expiry.** Either ends an open transfer, revokes or expires its open codes, and ends
  its holder session.
- **Mutation checks.** 22: 20 caught, after one gap gained a test (the parser's reading of an upper-case O,
  which the engage test only hit when a random code held a zero). Two survive as a layered pair: the
  lookup's state check and the unit's re-check under lock each refuse a used code alone.

**Practical note on Batch 3b (codes and holder sessions: the API).**

- **Routes.**
  - §34.2 C: `POST /credentials/{id}/share-codes`.
  - §34.2 D: `POST /credential-transfer-sessions`, `GET …/{presentation_id}` (the §15.6 projection) and
    `…/cancel`.
  - §34.2 E: `POST /holder/sessions` (redeems the request code and sets the cookie), `GET …/current`,
    `…/current/credential-selection` and `…/current/cancel`.
  - The rest of groups D and E arrives with the batches that give them meaning.
- **Authorization.** Four new actions:
  - `sharecode.issue`: `issuer_admin` with `can_issue`;
  - `transfer.create`: `relier` with `can_rely`;
  - `transfer.read` and `transfer.cancel`: `relier`, so a relier that loses `can_rely` can still read and
    cancel its own transfers.
  - A transfer is found by the caller's own institution only. The BOLA suite now covers the transfer and
    share-code routes, with an intruder holding every role and both capabilities.
- **The holder channel.** Its own mode in the routes table.
  - Authenticated by the `ukyc_holder` cookie (`HttpOnly; Secure; SameSite=Strict; Path=/api/v1/holder`),
    never a tenant key. A holder route may not declare a tenant action, and a test enforces it.
  - Each route has a minimum scope.
  - The §24.6 headers: `frame-ancestors 'none'`, `nosniff`, `no-referrer`, `no-store`.
  - An `Idempotency-Key` is required, and derives the domain command.
- **Redemption limit.** 20 code redemptions per source per minute, counted in Valkey
  (`internal/ratelimit`). If Valkey cannot count, nothing is redeemed (T-CA-03), and a gateway without
  Valkey refuses redemptions from the start.
- **Sweeps.** `transfer-expiry` and `code-expiry`. A transfer is the platform's, so a sweep scoped to
  tenants is scoped by the transfer's relier.
- **Tests.**
  - A transfer to selection over HTTP: the cookie and headers, the holder's exact view, the relier's
    unchanged `IN_PROGRESS`, another relier's 404 and the issuer's 403, and cancellation closing the
    session.
  - The channel's own rules: no cookie or a tenant key is 401; a missing key is refused; one `NOT_FOUND`
    for every failure; the limit, and failing closed.
  - The sweeps, including their tenant scope. The authorization table and the route classification.
- **Mutation checks.** Eleven.
  - Nine were caught at first, and a tenth after the throttle's HTTP mapping gained a test.
  - The holder scope check survives because no route yet needs more than `ENGAGED`. The consent routes
    of batch 5 are the first that do, and it is tested there.

**Practical note on Batch 4 (validation).**

- **The platform verifies as a relier would.** `transfer.Validator` runs `internal/verifier` over a
  snapshot that `trust.SnapshotProvider` reads through a pool of its own, whose every connection takes on
  `ukyc_verifier` (`db.VerifierPool`, `SET ROLE`). That role reads the registry, its checkpoints and the
  published status lists, and nothing of any institution's; the bootstrap script now grants it to the app
  role so the pool can take it on. This settles Sprint 1.5's deferral.
- **Authenticity, then validity** (§30.14 rows 4–11), each recorded as evidence bound to the transfer
  (migration 000027: evidence belongs to a session or to a transfer, never both, and a transfer's is
  always in the presentation context):
  - VALID → `ISSUER_SIGNATURE_VERIFIED`; INVALID → `CREDENTIAL_SIGNATURE_INVALID`, except another
    environment, which is `CREDENTIAL_INVALID(ENVIRONMENT_MISMATCH)` (HG-ENV); SUSPECT →
    `CREDENTIAL_INVALID`, since Phase 1 accepts no credential in a compromise window.
  - Status REVOKED, SUSPENDED or SUPERSEDED, time past validity, or assurance below the minimum asked
    for, each end the transfer with their own reason.
  - UNKNOWN is never a verdict: three attempts a minute apart, then `INCONCLUSIVE`.
- **The consent is drafted, not asked.** On `CREDENTIAL_VALIDATED` the transfer writes its
  `TRANSFER_DISCLOSURE` artefact (§23.3) REQUESTED, in the same unit: provider, recipient, purpose,
  the exact claims (those asked for that the credential carries), the validity, the relier's policy
  version, the relier's nonce digest — and the digest of the very text the holder will be shown, rendered
  from the platform's own catalogue. It has no grant until it is granted.
  - The catalogue (purpose and claim wording, the consent template) came forward from batch 5, because
    the artefact cannot be written without the text it commits to.
- **Tests.** Validation to `CREDENTIAL_VALIDATED` with both evidence records and the artefact checked
  field by field; each failure terminal with its reason and no consent; a tampered signature and a
  credential of another environment; and the retries, first with no checkpoint to verify against, then
  with no list published.
- **A defect the tests caught.** The first draft let the `consents` default fill `granted_at`, so a
  drafted consent looked granted. It is written NULL, and granted once, later.
- **The artefact is stored as `jsonb`**, so its bytes come back formatted by the database rather than as
  written. Its digest is therefore taken over the canonical form, and a test re-canonicalises what was
  stored and digests that, rather than trusting the code that wrote it.
- **Mutation checks.** Fourteen: twelve caught, after three gaps gained tests — the digest was compared
  against the function that produced it, a refusal at authenticity was indistinguishable from one at
  validity, and nothing exercised the guard on which findings a transfer may record.
  - Two survive: the overall-assurance check, which the per-claim check repeats for every fixture
    credential, and a mutation of the evidence record that changes nothing (a transfer's binding already
    takes precedence over a session's).


**Practical note on Batch 5 (consent and the holder page).**

- **The holder reads the platform's text, and confirms that text.** `GET /api/v1/holder/sessions/current/consent`
  re-renders the consent from the stored artefact and the registry's names for both institutions, and
  refuses to show anything whose digest is not the one the artefact committed to when it was drafted: if
  the catalogue changed underneath a drafted consent, the holder is shown nothing rather than other
  words. A confirmation carries that digest back, compared in constant time (B1).
- **Confirming is `CAPTURED`, not `GRANTED`** (§30.14 row 12, §30.15). The grant belongs to holder
  verification in batch 6, in its unit. Declining is `CONSENT_DENIED` on both records, with the
  transfer's terminal reason, and the relier sees only `NOT_COMPLETED / HOLDER_DID_NOT_COMPLETE`.
- **Revocation** (`consent:revoke`, §30.14 row 17) needs a `VERIFIED_HOLDER` session and a `GRANTED`
  consent. Batch 5 tests both refusals; the path through a granted consent is tested in batch 6, which
  is where a holder can first be verified — no test drives a state the product cannot yet reach.
- **The anti-CSRF token (B5).** `csrf_token` is in every holder view: an HMAC of the holder session id
  under the platform's digest key, so nothing is stored for it and it dies with the session. Every
  non-GET holder route now requires it in `X-UKYC-Holder-CSRF`, checked in `protectHolder` before the
  handler runs — the second lock on a door the `SameSite=Strict` cookie already holds.
- **The development holder page** is served from the platform's own origin at `/holder/`, in `dev` only,
  under the §24.6 headers, with its markup, stylesheet and script as separate files because
  `default-src 'self'` forbids inline script. It speaks only to `/api/v1/holder/...`. It is a stand-in
  for a front end: no design, no translation, no accessibility review.
- **Holder retries.** A holder is no API principal, so no idempotency record is stored for the channel;
  the key becomes the command id. A command already applied to a transfer is now recognised before the
  preconditions it has itself carried the transfer past, so a retried confirmation is the same answer
  rather than `CONSENT_NOT_OPEN`. Selection was given the same check: a retried selection used to fail
  as a spent code (404).
  - Opening a session cannot be replayed this way — the token is shown once and kept only as a digest —
    so a retried `POST /api/v1/holder/sessions` is still a 404. The page re-reads the session instead.
- **A transfer's end takes its consent with it** (§30.14 cancel and expire rows, §30.15). This became
  reachable only now, because before batch 5 no consent could be answered: cancelling revokes a
  `CAPTURED` or `GRANTED` consent with `SESSION_CANCELLED`, and expiry expires one that was never used.
  The consent is locked with the transfer in the same unit. Holder verification's own failures
  (`SESSION_FAILED`) belong to batch 6, which is where they first exist.
- **A consent past its validity** is not open to answer even before a sweep reaches it: the read
  compares `valid_until` against the database's clock. A consent's validity is its transfer's.
- **Tests.** The text and its digest, the confirmation, the audit (the platform drafted it, the holder
  session answered it, and no other tenant's chain holds any of it); a confirmation of other text, from
  a scope too low, and of a consent already answered; a recipient renamed after drafting, where the
  holder is shown nothing rather than other words (and the artefact itself cannot be moved to match);
  declining and the relier's coarse view; cancellation and expiry carrying the consent with them; a
  consent past its validity; the refusals that guard revocation; the token's derivation and that nothing
  of it is stored. Over HTTP: the scope refusal on the first route that needs more than `ENGAGED`, a
  change without the token and with a wrong one, a wrong digest, the confirmation, and the page with its
  headers, in dev and outside it.
- **Mutation checks.** Twenty-two, all caught, after three gaps gained tests: the gateway's scope check
  was masked by the service's own (the test now asserts which layer refused, which also closes batch
  3b's survivor), nothing exercised a consent past its validity, and nothing ended a transfer that had a
  consent to take with it.


**Practical note on Batch 6 (holder verification).**

- **One capture, evaluated twice.** `POST …/challenges` draws a challenge — a 128-bit nonce, a
  four-character visual code and an active sequence, kept only as digests, one live per transfer, and
  carrying the consent artefact's digest (control C5). `POST …/captures` answers it, and the platform
  evaluates liveness first and the 1:1 match **only on PASS**: matching a spoof would make the matcher
  an oracle for "does this media resemble the subject". Both evidence records carry the same
  `capture_id` and `challenge_id`, which the platform issues — never the provider.
- **HG-CAPTURE is the provider's to assert and the platform's to judge.** The provider reports the code
  and sequence it saw, whether one face was there throughout, and whether the match was computed over
  the frames liveness was; the platform compares the echo with the challenge it issued. A capture that
  fails any of it is `LIVENESS_FAILED(CAPTURE_INTEGRITY)`, including the split capture of 00 C1.
- **Provider Contract v1, platform side** (`transfer.PresentationProvider`). It reports signals and
  assertions; thresholds (`ThresholdsV0`), the outcome matrix and every state change are the platform's.
  Phase 1 has two stand-ins — the dev `standin.Presence`, in two halves with a signed, nonce-echoing
  response like every other stand-in, and `testenv.Presence` for tests that run without the dev tag.
  The engine's adapter and the contract files stay in P1.12 (Sprint 1.8).
- **The issuer's reference is opened for one comparison** (`biometricref.ForCredential`): ACTIVE only,
  under `HOLDER_MATCH`, the issuer's own biometric key, and wiped after the call. The unwrap is on the
  **issuer's** chain with the purpose of use; the transfer and the relier are not in it, so a bank
  cannot learn where its customer went. A reference that is not ACTIVE is `UNKNOWN`, not a mismatch:
  the transfer is `INCONCLUSIVE` and the holder is told to refresh with their bank.
- **Attempts and the throttle** (§15.8). Each capture spends an attempt, counted in the same unit as the
  outcome; three is the cap, and `UNKNOWN` at the cap is `INCONCLUSIVE`. A lineage that has failed five
  times in a day, across every relier, is locked (`HOLDER_VERIFICATION_LOCK`) — counted from the
  transfers themselves, so there is no new table and no relier can read it. The holder's notice through
  the issuer channel is P1.11.
- **The design counts attempts on the retry transition; the code counts them at the capture.** The cap
  a holder meets is the same, and a crash between evaluating and settling cannot leave an attempt
  uncounted while the challenge is spent.
- **What is rejected before evaluation** (§17.1) — a challenge that is not live, a nonce or visual code
  that is not the one issued, a duration outside the bounds, a digest that is not a SHA-256 or that some
  capture has used already — spends nothing: no attempt, no state change, no evidence. Neither does a
  provider that cannot answer, so the same challenge can be answered once it is back.
- **`HOLDER_VERIFIED` and `GRANTED` are one unit** (B3), with `holder_verified_at`, the holder session
  widened to `VERIFIED_HOLDER`, and both evidence records. Only from that point does the relier learn
  that a holder was verified and which institution verified them (§15.6).
- **The match is of the face liveness tracked** (contract P5). The platform passes the liveness
  evaluation's `face_track_id` as the probe and refuses a match that comes back tracking another face:
  `LIVENESS_FAILED(CAPTURE_INTEGRITY)`, because a match of a second face in the same frames says nothing
  about who was there. Both evidence records carry the track id in their signals.
- **Tests.** The happy path with both evidence records, the challenge spent, and the relier's view
  before and after; the outcome matrix, each failure with its reason, its evidence and its revoked
  consent; three unknown attempts to `INCONCLUSIVE`; six rejected uploads that change nothing; a
  superseded challenge; a suspended block's reference; the issuer's audit of the unwrap, which names
  neither relier nor transfer; the lineage lock, with the credential untouched; a provider outage; and,
  now reachable, a verified holder taking their consent back. Over HTTP: challenge, capture,
  `HOLDER_VERIFIED`, and a relier's view that names nothing of the capture. A counting provider proves
  that a rejected capture reaches no provider at all.
- **Mutation checks.** Thirty-one, thirty caught, after four gaps gained tests: nothing had answered a
  challenge too late, nothing distinguished a duplicate capture refused before evaluation from one the
  database caught after it, nothing read the tracked face out of the evidence, and a second capture
  after verification was refused for a reason no test pinned down.
  - One survives: the guard that the consent a challenge was issued for is still the captured consent
    with the same artefact digest (control C5). Nothing in the present flow can move a consent while its
    transfer waits for a capture, so the guard is defence against a path that does not exist yet. It
    stays, because the day one does exist is not the day to discover the guard was missing.


**Practical note on Batch 7a (pre-disclosure).** Batch 7 is two commits: 7a, the relier's own decision;
7b, the re-checks, the authorization and the presentation receipt.

- **The `relying` policy section is accepted now** (09 §28.3): accepted issuers per purpose (`"*"` for
  any registered one), allowed provider classes, whether a credential that itself rests on reliance is
  accepted, and how stale a status may be. A purpose the section does not mention accepts no issuer, and
  a policy with no `relying` section accepts nothing at all — an institution that has not said what it
  relies on has not decided to rely. `STAND_IN` evidence is refused outside dev by the parser, not by a
  check at the far end.
- **`Policy.PreDisclose` is pure** (09 §28.4's transfer table): HG-ISSUER-TRUST (the registry still lets
  the issuer issue, and this relier accepts it for this purpose), HG-RELIANCE-BASIS, then the provider
  classes behind the credential's own evidence. A credential that says nothing about what produced its
  evidence is refused for saying nothing. Every decision carries the three gate results and the exact
  policy version and digest that produced it.
- **The decision is a record** (migration 000028): `decisions` now belongs to a verification session or
  to a transfer, never both, and a `PRE_DISCLOSURE` decision has outcome ACCEPT or REJECT, no score
  result and nothing to supersede. It is written in the **platform's** tenant, for the relying
  institution — a relier's own audit export still holds no transfer.
- **What the relier is told.** `POLICY_REJECTED` carries the relier's own reason codes in its projection
  (§15.6): they are its own policy's, and say nothing about the credential. A refusal ends the transfer
  and takes the holder's consent with it.
- **Where it runs.** A sweep (`transfer-pre-disclosure`) leases transfers in `HOLDER_VERIFIED`, as
  validation's does; the lease is now shared between both steps.
- **Tests.** The relying section as written and the copies it hands out; the decision table row by row,
  as a pure function; acceptance with its gate results, its tenant and the transfer naming its decision;
  each refusal with its rule, its reason, the relier's view and the revoked consent; and a policy with no
  relying section accepting nothing.
- **Mutation checks.** Fifteen, all caught, after two gaps gained tests: nothing had parsed a policy that
  accepted stand-in evidence outside dev, and nothing asserted that the transfer names the decision it
  rests on.


**Practical note on Batch 7b (authorization and the presentation receipt).**

- **§15.7, in the transaction that authorizes.** The credential is verified again against the registry
  snapshot and the issuer's latest published list — status, key standing, validity — and the consent is
  read again; a relier's own `max_status_age` is applied on top of the platform's. Any failure goes to
  its own terminal (`CREDENTIAL_REVOKED`, `CREDENTIAL_INVALID`, `CREDENTIAL_EXPIRED`, `INCONCLUSIVE`,
  `CONSENT_REVOKED`) and nothing is disclosed.
  - §30.14's consent-revoked row is now the holder's **or** the service's: a consent can end by paths the
    transfer does not see (P1.11's withdrawal will be one), and the re-check must be able to follow it.
    The design table is amended to say so.
- **One unit** (§30.14 row 24): the authorization `ISSUED` (audience, purpose, action, the exact claims,
  the credential's digest, 24 h), the consent `CONSUMED` **by that authorization**, every piece of
  evidence the transfer rests on `CONSUMED` by it too, the receipt stored, and the transfer `AUTHORIZED`.
  A relier can never hold an authorization whose consent was not spent for it.
- **The presentation receipt** (§15.5) is signed before anything is written, by the platform's
  `presentation_binding` key in the trust agent — under a schema the agent checks, so an agent that is
  asked to sign a receipt for a failed check, a claim value or an audience that is not an institution
  refuses. A deployment whose agent holds no such key authorizes nothing and says which key is missing;
  nothing is authorized without a receipt, because a relier accepts no bare credential.
  - The receipt is stored as base64url bytes, not as jsonb: a signature is over exact bytes, and a
    database that reformats them would break it. It names the evidence by a digest of the record's own
    keyed input digest — enough to tie a receipt to the summary a relier is given, and nothing that can
    be turned back into a capture.
- **Tests.** Authorization end to end, with the consent and every evidence record spent by it and the
  receipt verified under the platform's key as a relier would (and carrying no person, score or
  distance); a link-only transfer that discloses nothing; a credential revoked after acceptance; a
  consent revoked by another path; a holder's own revocation; a deployment with no receipt signer. In
  the agent: a presentation receipt signed and verified, and seven malformed ones refused.
- **Mutation checks.** Fourteen, twelve caught, after four gaps gained tests (link-only, a consent ended
  outside the transfer, the missing-signer reason, and the receipt's audience).
  - Two survive. The consent is re-read **inside** the authorizing transaction as well as before it;
    only a race between the two could tell the difference, and the guard is there for exactly that race.
    And a credential can expire only by time passing, which no test can do while its status list stays
    fresh — the branch belongs to the verifier, whose own tests cover `Validity`.


**Practical note on Batch 8 (delivery).**

- **Custody moves** (§22.11, migration 000029). The claims are opened from the **issuer's own
  disclosures** under `MATERIALIZATION` — the openings of exactly the commitments its signature covers —
  filtered to what the authorization names, and re-sealed under the **relier's** `pii` key into
  `delivered_claims`, which is append-only. The issuer crypto-shredding its copy later does not reach
  into the relier's, and the relier's own retention obligations begin there.
- **The relier verifies for itself.** A delivery carries the issuer's signed credential and its issuance
  receipt, the platform's presentation receipt, and each claim with the salt that opens the issuer's
  commitment to it. Nothing in it is a score, a distance or a capture; the holder check is a summary of
  results and provenance.
- **EP6 at release** (§30.17 row 2): the authorization ISSUED, unexpired and for this institution; the
  consent CONSUMED and not WITHDRAWN; and the credential itself put through **the same §15.7 code that
  ran at authorization**, split out so release asks the same question. A failure revokes the delivery and
  invalidates the authorization; a late one expires both.
- **A second retrieval reads the relier's own copy**, under `RELIER_ACCESS` and its own principal. The
  issuer is not asked again, and nothing is materialised twice.
- **Withdrawal after use** (§23.6): the consent goes to `WITHDRAWN`, and an open delivery is revoked with
  its authorization. What was already materialised stays — no one reaches into another institution's
  custody — and the transfer stays `DELIVERED`. The holder withdraws; carrying that to the delivery and
  the authorization is the platform's own act (§30.17 row 4).
- **What a delivery rests on is watched, not merely re-checked.** A sweep ends open deliveries whose
  credential is no longer ACTIVE or whose issuer or relier has been suspended or lost its capability
  (§30.16 row 4) — so an authorization stops being usable when the ground moves, not when someone
  happens to ask.
- **Withdrawal is on the session**, `POST …/consent:withdraw`, rather than the contract's
  `/holder/consents/{consent_id}/withdraw`: a holder session is bound to one transfer, so naming a
  consent in the path would let a holder ask about one that is not theirs to ask about. 12 §34.2 E says
  so; the consent history route that lists several arrives with P1.11.
- **Tests.** Retrieval end to end, with the claim opening the issuer's commitment, the copy in the
  relier's own tenant under its own key, a second retrieval reading that copy, and the relier's view;
  link-only delivering nothing; withdrawal before and after retrieval; expiry by a late relier and by the
  sweep; a credential revoked before retrieval; the cascade for a revoked credential and a suspended
  issuer or relier; a stranger retrieving nothing. Over HTTP: the whole path to a delivery, another
  relier refused, and withdrawal afterwards.
- **Mutation checks.** Twenty-four, twenty caught, after five gaps gained tests (the cascade itself, the
  relier's custody of the copy, withdrawal's scope, a second withdrawal, and the release re-check).
  - Four survive, all guards behind another guard: the withdrawn-consent and invalidated-authorization
    clauses in the release check (the delivery's own state moves with both, so only a race could tell
    them apart), the outer copy of the withdrawal's state check (the one inside the transaction is what
    decides), and the claim filter (development fixtures issue single-claim credentials, so a filter that
    kept everything would keep the same one claim).


**Practical note on Batch 9 (API and security).**

- **Group F is built** (`GET /api/v1/consents/{consent_id}`): an institution reads the consents of its
  own verification sessions, and a relying institution reads the transfer consent it was given — but only
  once the holder has been verified. Before that, a consent it could read would tell it the credential
  validated, which is exactly the status oracle §15.6 exists to prevent. A consent that is not the
  caller's is not found, whoever they are.
- **The projection is tested over every terminal**, not only the ones a test happens to reach: every
  pre-verification ending — a denied consent, a cancellation, an expiry, an invalid signature, a revoked,
  expired or suspended credential, inconclusive trust data — shows the relier the same
  `NOT_COMPLETED / HOLDER_DID_NOT_COMPLETE`. Holder verification's own failures show
  `HOLDER_VERIFICATION_NOT_PASSED`, which is about the relier's channel and says nothing about the
  credential. After verification the relier is told exactly where its transfer ended.
- **Issuer blindness, across everything.** One test runs a whole transfer to delivery and then reads the
  issuer's domain events, audit records, evidence, consents, credentials and delivered claims: none of
  them names the transfer, the relier or the holder session.
- **Valkey is an accounting device, not an authority** (§35). With it down, codes cannot be redeemed —
  that fails closed — while consent, challenges and captures carry on, because none of them asks Valkey
  anything.
- **Mutation checks.** Eight, all caught: the consent read's ownership and its pre-verification silence,
  the artefact it shows, and four ways the projection could have told a relier more than §15.6 allows.


**Practical note on Batch 10 (drill, docs, review).**

- **`scripts/drills/transfer.sh`** — 32 checks with the real binaries, as separate processes: a trust
  agent holding `registry_ops`, `trust_log` and now `presentation_binding`, Bank A's own signing agent,
  and the gateway with its stand-ins, driven over HTTP with the platform's own timers doing the
  platform's work. Bank A issues a bound credential; Bank B asks and is told nothing; the holder opens
  the platform's channel with the code, chooses the credential, reads the platform's text and confirms
  it, and proves they are the holder with one capture; only then does Bank B learn who verified its
  customer; the platform decides, authorizes and delivers on its own; Bank B retrieves and checks
  everything for itself. Then a presenter who is not the holder, a revocation between authorization and
  retrieval, and two replays.
- **`trustctl delivery verify`** is new, because the drill's most important check needed it and so does
  a real relier: it verifies the issuer's signature and receipt against the registry, the presentation
  receipt under a **certified** `presentation_binding` key and addressed to itself and this
  presentation, and that every claim opens the issuer's own commitment. A relier runs it from outside
  the platform and takes the platform's word for nothing.
- **What the drill found, and the pass after it.** Three defects, each fixed with a test:
  - a challenge asked for before a consent existed returned 500, because the consent's columns were read
    as though they were always there;
  - a credential revoked after `AUTHORIZED` but before the delivery was created left the authorization
    standing — §30.14's own `AUTHORIZED → AUTHORIZATION_REVOKED` row, which nothing implemented;
  - the re-check at authorization turned the platform's own staleness into a verdict: an unreadable
    registry or a stale list settled `CREDENTIAL_INVALID` or attempted an `INCONCLUSIVE` that §30.14 does
    not allow from `PRE_DISCLOSURE_ACCEPTED`. It now defers (`ErrNotYet`) and the sweep tries again;
    release says so to the relier rather than handing anything over.


## Decisions Recorded Up Front

| Topic | Decision |
|---|---|
| Holder enrollment (product owner, 2026-09-19) | The minimum of P1.12 comes forward: orchestrated enrollment from the **stand-in** capture, dev only, so a transfer can run end to end over the API. The liveness engine adapter, Provider Contract v1 files and conformance stay in P1.12 (Sprint 1.8), and the product owner is asked for the engine's current path before it starts |
| Consent's two grant paths (§30.15 carry note) | Onboarding consents are still created `GRANTED`. `GRANTED` is declared re-enterable (the kernel rule added in Sprint 1.5), so a transfer consent's `CAPTURED → GRANTED` is legal. No new kernel rule |
| Holder sessions | An opaque 256-bit token in an `HttpOnly; Secure; SameSite=Strict` cookie, stored as SHA-256. Bound to one transfer; scope grows `ENGAGED → SELECTED → VERIFIED_HOLDER`; 30 minutes idle, bounded by the transfer |
| Codes | 128-bit random, stored hashed, with a 10-character human form. Request codes last 15 minutes and share codes 10; each is single-use, with 5 redemption attempts per code. A wrong or used code is a uniform 404 |
| Presentation receipts | Signed by the platform's `presentation_binding` key: root-certified like `trust_log`, held by the trust agent, and signed only under the `ukyc/presentation-receipt/v1` schema. It is a platform-trust mechanism (01 §5.3), replaced by a holder device key in Phase 2 |
| The platform's own verifier | Transfer validation runs `internal/verifier` over a snapshot that `trust.SnapshotProvider` reads through the `ukyc_verifier` role (`VERIFIER_DSN`), a pool that can read the registry and status lists and nothing of any institution's. This resolves Sprint 1.5's deferral |
| Rate limits | Valkey holds counters only, and fails closed on code redemption and captures (I13). Single-use state lives in PostgreSQL |
| `LINK_ONLY` | The transfer carries it (empty claims, `LINK_ONLY` action, no claims delivered). Linking the blocks is P1.11 (Sprint 1.7) |
| Liveness | Stand-in only. Before P1.12, ask the product owner for the engine path |
| Whose chain a transfer is audited in (batch 3) | The platform tenant's. The transfer, its request codes, holder session, and later its consent, challenges, authorization and delivery are the platform's records. The relier reads its transfer only through the projection, found by `relying_institution_id`; its own audit export can therefore never be a status oracle. The share code alone is the issuer's, and its redemption is recorded there naming neither the transfer nor the relier |
| Holder-route idempotency (batch 3) | The idempotency store is keyed by API principal, and a holder is not one. On holder routes the `Idempotency-Key` derives the domain command id, so a retry replays the command rather than repeating it (the Phase 1A crash-safety mechanism); codes are single-use by nature |

## Definition of Done (Sprint 1.6)

- [x] Every batch committed with `verify.sh` green (the branch's PR and CI are the product owner's to open)
- [x] Transfer, token, authorization and delivery machines, and consent's transfer rows, in the conformance suite
- [x] T-TR-01…18, T-TR-20…23, T-CN-01…04, T-CN-06, T-AZ-03, T-AZ-04, T-CA-01…04 green
- [x] A reviewed pass against the design before the sprint is called done: 04 §15–18, 07 §22.11, 08 §23–24, 09 §28 (transfer), 10 §30.14–30.17 and §30.21, 11 §33 (transfer), 12 §34.2 D–F. The pass also covers every other machine's effects on the new aggregates
- [x] `docs/phase-status.md` and this plan updated as built

## Sprint Review

**Delivered (2026-09-26):** all ten batches, in eleven commits — `a5007f4`, `1003e9b`, `b87ad34`,
`a092d34`, `03b8418`, `43780cb`, `1baa45e`, `e61c46f`, `f33c240`, `417cf38`, `df72423`, and this one.

- **The sprint goal is met.** A person verified once at Bank A can be accepted by Bank B, with the
  holder in the middle of it and neither bank learning what it should not:
  - Bank B asks for claims and names no holder; until the holder is verified it is told only
    `IN_PROGRESS`, and every pre-verification ending looks the same to it.
  - The holder is the only one who can bring the two together, with a code from each side, on the
    platform's own channel.
  - The consent text is the platform's, and the confirmation carries the digest of the exact words shown.
  - One capture proves a live person and that they are the holder the credential was issued to; the
    issuer's reference is opened for that one comparison and wiped.
  - Bank B's own policy decides whether to accept at all, before anything is disclosed.
  - The claims move into Bank B's custody with the salts that open Bank A's signed commitments, and a
    presentation receipt that names Bank B alone.
  - Bank A is never told where its credential went.
- **Scale.** 29 migrations; 60 API routes; 21 machines in the conformance suite; 45 packages (766 tests)
  and 42 under the dev tag; three process drills — the trust registry (25), issuance (23) and the
  transfer (32).
- **Mutation checks this sprint.** 132 across the batches. Every survivor is recorded with its reason:
  each is a second layer of a control the first layer already enforces, or a branch the development
  fixtures cannot reach.

**The pass against the design.** Section by section, every row and field: built, or deferred with a
reason.

| Section | Result |
|---|---|
| 04 §15.1–15.5 Transfer, codes, receipts | Built. The request names no holder; codes are hashed, single-use and uniformly 404; the presentation receipt is signed by the platform's `presentation_binding` key under a schema the agent checks |
| 04 §15.6 Relier projection | Built, and tested over **every** terminal (batch 9), not only those a test passes through |
| 04 §15.7 Re-checks | Built, and the same code runs at release. The pass found that the platform's own staleness was being turned into a verdict; it now defers |
| 04 §15.8 Caps and throttles | Built: three holder-verification attempts, five lineage failures a day, ten share-code redemptions an hour, twenty code redemptions a minute per source. "Transfer requests per relier per minute" is configurable and not configured: no Phase 1 deployment has a number for it |
| 04 §15.9–15.10 Pre-disclosure and delivery contents | Built. The delivery carries the credential, both receipts, the claims with their salts and the holder summary |
| 04 §16 Verification of a credential | Built in batch 4 by the isolated verifier, through the `ukyc_verifier` role |
| 04 §17 Transfer-time liveness | Built. §17.2's "capture material is destroyed after evaluation" is vacuous in Phase 1: no media is stored, only a reference and a digest. The frames digest is P1.12's, with the engine |
| 04 §18 Holder matching | Built, including the probe's face track. "Reference unavailable → INCONCLUSIVE" and the issuer's blindness are tested |
| 07 §22.11 Materialisation | Built: opened under `MATERIALIZATION`, re-sealed under the relier's `pii` key, written once. HPKE push delivery is Phase 2, contract-only |
| 08 §23.3–23.5 Consent artefact, capture, threats | Built. B1–B5 are each enforced and tested; the "equal prominence" of the decline button is the dev page's, and a UX review is Phase 2 |
| 08 §23.6 Withdrawal | Built. The notice to the recipient and the link's move to `RETENTION_ONLY` are P1.11 |
| 08 §24.1–24.7 Authorization | Built: principals, the matrix, the disclosure matrix, the authorization record, the holder session rules and the enforcement points EP1–EP6 |
| 09 §28.3–28.4 Policy and pre-disclosure | Built: the `relying` section and the transfer decision table, as a pure function with its gate results recorded |
| 10 §30.14 Transfer | All rows built. The pass amended one: the consent-revoked row is now the holder's **or** the service's, because a consent can end by paths the transfer does not see |
| 10 §30.15 Consent | The transfer rows are built. A transfer's end carries its consent with it |
| 10 §30.16 Authorization | Built, including invalidation before a delivery exists — which the drill found missing |
| 10 §30.17 Delivery | Built: available, materialized, expired, revoked |
| 10 §30.21 Single-use tokens | Built for request codes, share codes and capture challenges |
| 11 §33 Data model | Built. `delivered_claims` holds the claims and their key; the presentation receipt is kept on the transfer rather than in that row, because it is the transfer's statement and is read without opening anything |
| 12 §34.2 D, E, F | Built. Withdrawal is served on the holder's own session rather than by consent id (12 §34.2 E says why); the consent **history** route, which lists more than one, is P1.11 |

**Deferred, with reasons, and already in the plan's Out of Scope:** reuse onboarding and reliance links
(P1.11), notices including the lineage-throttle notice (P1.11), KYC change propagation (P1.14), and the
liveness engine adapter with its contract files and conformance (P1.12, Sprint 1.8) — for which the
product owner is still to be asked for the engine's current path.

## Retrospective

- **The drill earned its place again.** Three defects reached it that the unit and API tests did not:
  a NULL read on a consent that did not exist yet, a missing row of §30.14, and the platform treating
  its own staleness as a verdict. Each is the kind of thing that only appears when real processes run
  on real timers in an order nobody chose.
- **Mutation testing keeps paying, and keeps needing judgement.** Several survivors were genuinely
  redundant second layers; two were tests that did not distinguish which layer refused. Naming the layer
  in the assertion — the gateway's message against the service's — turned three of those into kills.
- **Batches with a migration and an API in them are too big.** Batches 3 and 7 were split in flight, and
  both were better for it. Sprint 1.7 should plan the split up front.
- **A design that answers questions is worth the reading.** Every ambiguity this sprint — who may revoke
  a consent, what a relier sees at each terminal, what a receipt names — was already settled in the
  design; the work was finding the paragraph, not inventing the answer.

## Out of Scope

- Reuse onboarding, intake and reliance links (P1.11, Sprint 1.7): T-TR-19, T-CN-05, the link part of
  T-TR-24, links to `RETENTION_ONLY` on withdrawal, reliance challenges.
- Notices, including the holder's lineage-throttle notice through the issuer channel (P1.11).
- KYC change propagation (P1.14, Sprint 1.7).
- The liveness engine adapter and Provider Contract v1 conformance (P1.12, Sprint 1.8).
- HPKE delivery, WebAuthn holder keys and holder-signed consent (Phase 2).
