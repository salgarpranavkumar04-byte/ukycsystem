# uKYC — Gate 1B Record

**Gate:** 1B, Reusable Credential Core ([16 §44.1](16-phase-boundaries-and-roadmap.md#441-gate-checklists))
**Status:** **PASSED — 2026-10-02**, by the product owner's explicit acceptance ("gate 1B accepted,
continue with phase 2"). Eleven items: ten met, one partial by an explicit decision (the liveness
adapter, deferred to the end of the roadmap).
**Evaluated:** 2026-10-02, at the end of Sprint 1.9
**Branches:** Sprints 1.4–1.9, stacked. Sprint 1.4 is pushed; 1.5–1.9 are committed locally and not pushed.
Their PRs and CI are outstanding and are the one piece of gate evidence that cannot be produced from this
machine (no `gh` CLI, private repository).

This record says, item by item, what the evidence is and what is missing. **An item is *met* only if its
evidence is a test or artefact that exists in the repository and passes.** Where something is partial, the
row says what is missing and the phase that finishes it, rather than reading as done.

## Checklist

| # | Gate 1B item | Status | Evidence | Missing |
|---|---|---|---|---|
| 1 | Bank A's signing agent issues a receipted PortableCredential; no credential exists unsigned or unreceipted | **Met** | Invariant I1 enforced in the database (migration 000021): a credential row cannot exist without a signature and a receipt. Signing happens in the institution's own agent over mTLS, pinned to that agent's certificate; the registry logs a credential only after verifying the issuer's signature under an ACTIVE `credential_signing` key and returns a `trust_log`-signed receipt naming the position. A failed issuance leaves no credential and keeps the orphan signature digest for reconciliation (T-FR-08…10). `internal/reconcile` checks each agent's signing log against every signature in its name | — |
| 2 | Bank B's verifier (isolated module, restricted DB role) verifies from bytes + snapshot + status list; negative vectors fail correctly | **Met** | `internal/verifier` (V1–V10) reaches no domain package and no database — enforced by `depguard` (T-SIG-16) — and runs over a snapshot read through the `ukyc_verifier` role. **E2E-02 assertion A** verifies the credential Bank B was *handed*, from its signed bytes, receipt, a registry snapshot and the published status list. Negative vectors: T-SIG-02…12, `ValidationRefusesForgeriesAndOtherEnvironments`, and mutants that strip the receipt or substitute the signature, each killed by assertion A | — |
| 3 | Planned rotation keeps historical credentials `VALID`; a compromise window classifies `SUSPECT` by `log_seq` | **Met** | **E2E-03**: two credentials under one key with the window between them. The earlier one verifies `VALID` before, during and after the incident — through a revocation, an emergency registration, an activation and two checkpoints — and the later becomes `INVALID (COMPROMISE_WINDOW)`. The window is enforced in three places: the verifier's verdict, the reliance the platform suspends, and the class each relier's notice carries. Mutants that ignore the window or move its boundary are killed by E2E-03 itself. T-SIG-05, T-SIG-06 | — |
| 4 | Transfer: every terminal reachable and tested; no biometrics before validation; single capture; consent granted only with holder verification; re-checks at authorization and release | **Met** | Every terminal is reachable and tested (`projection_terminal_test.go` over the full set; `TheOutcomeMatrixEndsATransferAtItsFirstFailure`). I3 (no biometrics before validation) is asserted in **E2E-02 assertion C** by comparing the earliest biometric finding against the validity finding. Single capture: both findings share one `capture_id`, with a mutant giving each its own killed by assertion C. Consent granted only with a verified holder: asserted in **E2E-02 assertion B** against the holder-match finding's own time. §15.7 re-checks at authorization and EP6 at release: `TheReChecksStopAnAuthorizationThatIsNoLongerTrue`, `NoDeliveryIsMadeAvailableOnGroundThatHasMoved` | — |
| 5 | The relier's projection leaks no status before holder verification; the issuer's tenant learns no relier identity | **Met** | §15.6's table in `relierStatus`, with `TheRelierSeesTheSameThingForEveryPreVerificationEnding` and T-KC-12. **E2E-04** asserts a live impostor's failed presentation reads identically to an abandoned one — `NOT_COMPLETED / HOLDER_VERIFICATION_NOT_PASSED` — with no issuer named. Issuer blindness is asserted as *data* in **E2E-02 assertion F** and **E2E-06**: no event, audit record, notice, link, consent, delivery or transfer row in the issuer's tenant names the relier, its institution or its tenant, searched as text so a name buried in a payload is found too | — |
| 6 | A reliance link is created only from reuse onboarding; non-transitivity green; notices routed | **Met** | Invariant I11 as a database trigger: a link's basis needs a DELIVERED transfer addressed to this institution **and** its own VERIFIED reuse session. **E2E-02 assertion E** asserts exactly one link with exactly one basis naming that transfer. Non-transitivity: no traversal API exists (`lintcheck/forbidden_endpoints_test.go`), reliance-based re-issuance is capped, and T-TR-19 refuses a delivery replayed into another institution's intake. Notices routed: `internal/domain/reliance/router.go`, **E2E-03**, **E2E-05**, **E2E-07** | — |
| 7 | Liveness adapter passes conformance against the stand-in; engine results always `UNVALIDATED_MODEL` and blocked outside dev/test | **Partial — deferred by decision** | The *platform* side of Provider Contract v1 is built and tested: one challenge, one capture, liveness then 1:1 match, the §18.2 outcome matrix, `HG-CAPTURE`, three attempts and the lineage lock. The labelling and dev-only controls that make the deferral safe **are** asserted at this gate: every finding carries its `provider_class`, a stand-in refuses to start outside `ENV=dev`, and `HG-PROV` refuses a `STAND_IN` or `UNVALIDATED_MODEL` finding outside dev (`lintcheck/standin_exclusion_test.go`) | The HTTP adapter to the real engine and its conformance run. **P1.12, deferred to the end of the roadmap by the product owner on 2026-10-02** ("the liveness we will integrate at last"). Recorded in the Decisions Log |
| 8 | G-02: the licence blocker for the InsightFace weights is recorded; no real biometric data is processed | **Met** | The non-commercial licence stays a documented deployment blocker in [`05`](05-liveness-engine-integration.md) and as R-22 and TH-45. No real biometric data exists anywhere in Phase 1B: every capture is a stand-in fixture reference, templates are synthetic, and §41.6's rules are asserted — a template is created only under `BIOMETRIC_REUSE_ENROLLMENT` consent, unwrapped only for `HOLDER_MATCH`, zeroed after comparison, 1:1 with no gallery anywhere in the core | — |
| 9 | E2E-01…07 green; the failure matrix F1–F40 covered | **Met** | E2E-01 (Sprint 1.2, 1A variant) and **E2E-02…07 built in Sprint 1.9**, all green in `verify.sh` under the dev tag. F1–F40 is a **checked claim**: `designcheck/failurematrix_test.go` reads §39 out of the markdown and fails if any row's named test does not exist, if the numbering has a gap, if §42's failure rows drift from the matrix, or if a row covered outside this module does not say why. It named 25 unresolved rows on its first run; all are now resolved, two of them by tests that did not exist (T-FR-06, T-TR-05) | — |
| 10 | Threat-model walk-through: each TH row marked implemented / partial / deferred with its phase | **Met** | [`14 §40.4`](14-threat-and-privacy-model.md): all 45 rows marked against the code with the file or test that justifies the mark — **31 implemented, 14 partial, none silently deferred**. `designcheck/threatwalk_test.go` fails if a threat has no mark, if a mark names a threat that does not exist, if a row is marked twice, if a partial or deferred row names no phase, or if a cited test has been renamed away; both checks were verified by breaking them. The privacy claims (§41) were walked the same way | — |
| 11 | Documentation updated; explicit acceptance | **Met** | Documents corrected to as-built in this sprint: §39's matrix made load-bearing; `15 §42.12.1` defines E2E-02's assertions A–F, which the strategy had referenced without ever defining; E2E-05's claim reduced to the two triggers that exist; `02 §8.4` records the holder-challenge notice; `10 §30.18` records the engine-fault exception to the score natural key; `09` cross-references it; `41.7` says plainly that its schedule is intended defaults and not behaviour; R-23 and R-24 added to the register | Accepted 2026-10-02 |

## What is open, and why it is open

Recorded here rather than left for someone to discover:

| Item | Why it is open | Phase |
|---|---|---|
| **R-23 — minimal disclosure is unverified end to end** | Every Phase 1B credential carries exactly one disclosable claim, because a block is built from `ovd.Claims`, which has no name and no date of birth. The selective-disclosure machinery is built and unit-tested; no end-to-end run has ever had a claim to withhold, so §37's minimality rests on unit tests alone. **E2E-02 assertion D fails the day a credential carries more**, so the gap cannot persist unnoticed | 1B or 4 — the product owner's call on whether to extend the signed-document stand-in now |
| **R-24 — Flow F's third trigger does not exist** | Evidence has an `INVALIDATED` state that nothing invokes, and nothing consumes the event. A provider found spoofable has no path to the reliances whose basis consumed its findings, although `reliance_link_basis` names every evidence id | 2 |
| **§41.7's retention schedule is not configuration** | `retain_rejected` and `retention_period` are named in the table and do not exist as policy keys. The retention *mechanism* is built and tested; §44.2 already defers the scheduler | 2 |
| **PRs and CI for Sprints 1.5–1.9** | Committed locally, not pushed. No `gh` CLI on this machine | Now, by the product owner |
| **P1.12, the liveness adapter** | Deferred to the end of the roadmap by decision | After Phase 6 |
| **TH-04, TH-05 — no validated presentation-attack detection** | Always a Phase 3 problem with a Phase 1 contract around it. This is why Phase 1B's output is not a production system, and the dev-only controls are what keep that honest | 3 |

## What this gate actually establishes

A person verified once by Bank A can be accepted by Bank B without being verified again from scratch —
with the holder in the middle of it, consenting to a page the platform rendered and proving they are the
holder in a single capture; with Bank B verifying Bank A's signature for itself, from bytes and a registry
snapshot, rather than trusting the platform; with Bank B making its own onboarding decision under its own
policy; and with **Bank A never learning that Bank B relied on it.**

Then, when the facts change, the change reaches Bank B — a new block version, a successor credential, the
predecessor revoked, Bank B notified, collecting, verifying and acknowledging — and **nothing that was
written before is rewritten.** When a key is compromised, the damage is bounded to a window measured in log
positions, and history survives it. When the holder withdraws, the reliance ends and what was already
delivered stays where it is.

And when any of it fails, it fails in a way that is terminal, audited, and says nothing to the wrong party.
