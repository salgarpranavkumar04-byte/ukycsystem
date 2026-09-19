# Sprint 1.5 Plan — Issuance, Status Lists and the Isolated Verifier (P1.7, P1.8)

_Status: IN PROGRESS (started 2026-09-19). Phase 1B, second sprint. Builds on Sprint 1.4 (trust registry and
signing agents), branch `feature/phase-1b-sprint-1.5-issuance-verifier`, stacked on the Sprint 1.4 branch
until that merges._

## Sprint Goal

Bank A issues a credential that Bank B can check without trusting the platform's word for anything but
freshness. By the end of the sprint:

- a VERIFIED onboarding session produces a **PortableCredential** ([04 §14.2](04-credential-and-presentation.md#142-portablecredential-v1)):
  - signed by Bank A's `credential_signing` key in Bank A's own agent;
  - receipted in the trust registry (`CREDENTIAL_LOGGED`);
  - carrying salted commitments, and no score, tier, decision or subject reference;
- Bank A's internal **IssuerCredentialRecord** keeps the why; claim values and salts are encrypted disclosure
  material;
- credential status lives in append-only events, and is distributed as **issuer-signed bitstring status
  lists** anchored in the registry;
- an **isolated verifier** — no database, no domain imports — checks a credential from its bytes, a registry
  snapshot at a signed checkpoint, and status-list bytes, and returns `VALID`, `INVALID`, `SUSPECT` or
  `UNKNOWN` with reasons.

## Batches

| # | Serves | Batch |
|---|---|---|
| 1 | T-SM-11, T-TR-25 | ✅ **Credential foundations.** The Issuance Job (§30.12) and Credential (§30.13) machines, in the conformance suite. Migration: `issuance_jobs`, `credentials` (signed columns immutable; a credential only from a job in `RECEIPT_PENDING`, invariant I1), `credential_status_events` (append-only), `credential_disclosures`, `credential_documents`, `credential_evidence`, `status_lists`, `status_list_allocations`. The PortableCredential v1 payload types and salted commitments (§14.3), with a test that the schema has no score, tier, decision, block id or subject reference |
| 2 | Gate 1B item 2 | ✅ **Signing through each bank's agent.** The core reaches each institution's own agent (`INSTITUTION_AGENTS`), accepting only that institution's certificate. Agent schemas for `ukyc/credential/v1` and `ukyc/status-list/v1` in institution mode, and `ukyc/issuance-receipt/v1` in trust mode, so none is a generic signer. The `trust_log` key certified by the root, like `registry_ops` |
| 3 | Gate 1B item 2; I1 | ✅ **Receipts.** The trust signer checks Bank A's signature against Bank A's ACTIVE `credential_signing` key in the registry, appends `CREDENTIAL_LOGGED` (a digest, never content), and returns a receipt signed by `trust_log` naming its `log_seq`. It refuses a signature it cannot verify |
| 4 | Gate 1B item 2; T-FR-08…10 | ✅ **The issuance pipeline.** Policy gains an `issuance` section. Steps: request on a VERIFIED session (idempotent per block version); assemble (portable claims, fresh salts, commitments, disclosure encryption, a random status index, `valid_until` per §14.4); sign; receipt; complete, inserting the credential and its first status event in one unit. A worker drives it with leases and backoff. Failures leave no credential and record an orphan signature digest; cancellation follows the block |
| 5 | Gate 1B item 2 | ✅ **Credential status and lists.** Suspend, reinstate, revoke, supersede, expire, and block cascades — as events, with a projection. Status lists: 2 bits per entry, ≥ 131,072 entries, gzip, uniformly random indexes, a new list at 80%. Published within 5 minutes of a change and every 15 minutes regardless, signed by the bank's `status_signing` key, anchored as `STATUS_LIST_PUBLISHED` |
| 6 | Gate 1B item 2 | ✅ **API.** `GET /api/v1/credentials/{credential_id}` and `/suspend · /reinstate · /revoke` for the issuer; `GET /api/v1/trust/status-lists/{issuer_institution_id}/{list_id}` for everyone (the full list, never an index). Signing-log reconciliation joins issuance receipts: a credential signature with no receipt, or a receipt with no signature, is a key-compromise indicator (T-SIG-15 complete) |
| 7 | T-SIG-02…12, T-SIG-16 | ✅ **The isolated verifier.** A snapshot type with no dependencies, built by a snapshot provider from a verified registry at a signed checkpoint; rollback against the last accepted checkpoint is detected. `internal/verifier` runs V1–V10 (06 §20.4) and status evaluation (08 §25.2: freshness, monotonic `list_version`). Depguard forbids its importing domain or database packages |
| 8 | Gate 1B items 2, 11 | **Drills, docs, review.** A committed drill: Bank A issues through its agent; Bank B's verifier accepts the credential; revocation, a planned key rotation, and a declared compromise (`SUSPECT`) each change the verdict as designed. Mutation checks. Docs as built. Sprint review and retrospective, including a pass against the design before it is called done |

**Practical note on Batch 1 (foundations).**

- **Machines.** `internal/domain/credential` holds the Issuance Job (§30.12) and Credential (§30.13)
  machines, and the conformance suite checks both: 14 machines now.
- **A kernel rule, made explicit.** §30.13 creates a credential ACTIVE and reinstates it to ACTIVE, but
  §30.0 rule 5 says an initial state is entered only by creation or a self-loop. The two contradict each
  other.
  - The kernel now lets a state be declared *re-enterable*: an initial state that is also a resting
    state, and may be returned to.
  - Only the credential's ACTIVE is declared so; every other initial state keeps the strict rule.
  - Tested: returning to an undeclared initial state is still refused, and a re-enterable state must be
    initial.
- **One event name per aggregate.** The job's completion emits `IssuanceCompleted` / `ISSUANCE_COMPLETED`,
  not `CredentialIssued` as the §30.12 table has it. The credential's own creation emits
  `CredentialIssued` in the same unit, and one name for two aggregates would be ambiguous.
- **Migration 000021.**
  - `issuance_jobs`, with one job per block version and policy.
  - `credentials`: I1 is enforced by trigger (a credential only from a job in `RECEIPT_PENDING` holding
    exactly its bytes, digest, signature, key and index), and its signed and record columns are
    immutable (K2).
  - Append-only `credential_status_events`.
  - `credential_disclosures`, keyed by the job, because they are written at assembly before the
    credential exists.
  - Commitment tables for documents and evidence.
  - `status_lists`, `status_list_allocations`, and append-only `status_list_versions`. 11 §33 calls the
    published versions `status_lists`; here the list and its versions are separate tables.
- **The format.**
  - `internal/portable` holds the PortableCredential v1 types and a strict parser, importing nothing from
    the domain, so the isolated verifier can read it.
  - `internal/crypto/commit` (Sprint 1.1) gains the document and evidence commitments of §14.3.
- **Tests.**
  - T-TR-25 walks every field reachable from the envelope, payload and receipt: no score, tier,
    decision, block, session or subject field.
  - T-SM-11 runs a real onboarding to a verified block, then shows the database refusing a credential
    without a job, without a receipt, or with bytes that are not its job's; and refusing any change to
    a written credential but its status.
  - The exact commitment constructions are pinned, and payloads are parsed strictly.
  - `testenv.Verified` onboards a stand-in person to VERIFIED, for later batches.
- **Mutation checks.** Seven, all caught in the end, three of them against the SQL triggers (re-applying
  the migration for each).
- **A mistake, corrected.** I first wrote `internal/crypto/commit` with a shell redirect, over the existing
  Sprint 1.1 package, without reading it. Nothing imported it, so nothing broke, but a tested design was
  replaced. It was restored from git and extended in a new file. The replacement had also been weaker: a
  mutation dropping its domain tag survived, which the extension's pinned-construction test now catches.
  New files only from here, and existing files are read before they are edited.

**Practical note on Batch 2 (signing through each bank's agent).**

- **Agent schemas.** The agent now signs the three issuance contexts, each checked against its schema.
  Each is signed only in its own mode, by the key of its purpose.
  - `ukyc/credential/v1` (institution mode):
    - a strict PortableCredential v1, in the agent's own environment;
    - an id and a lineage;
    - a known evidence basis, and levels AL1–AL3;
    - at least one claim, none repeated, each with a method and a time;
    - every commitment a 32-byte digest, so no value in clear;
    - the current schema version and a well-formed status reference.
  - `ukyc/status-list/v1` (institution mode): 2 bits per entry, at least 131,072 entries, and compressed
    bits that decode to exactly that size; a version, and a next-publication time after the publication.
  - `ukyc/issuance-receipt/v1` (trust mode): for the agent's own registry only, at a log position ≥ 1,
    with a 32-byte digest, an institution id, a key id and a time.
  - The agent cannot know whether a credential's claims are true (the issuance job does). It will not
    sign anything that is not a credential of this shape, so it stays a narrow signer, not an oracle.
- **The agent's environment.** An institution agent needs `AGENT_ENVIRONMENT` (default `ENV`) and will
  not start without dev, test or prod. It refuses a credential for another environment.
- **The format.** `internal/portable` gains the status-list payload and its bit codec:
  - two bits per entry, most significant first;
  - gzip then base64url;
  - decoding is bounded to exactly the declared size, so a small list cannot inflate into a large one.
  - The receipt payload gains `registry_id`, which binds a receipt to its trust domain. This goes beyond
    §14.2's example: without it, a receipt from one deployment's log could stand in for another's.
- **Reaching each bank's agent.** `INSTITUTION_AGENTS=<institution_id>=<agent name>@<https url>,…` is
  parsed strictly:
  - one agent per institution and one institution per agent (names and addresses);
  - never the name `trust`;
  - https only.
  - Each connection accepts only the certificate issued for that agent's name, so an address leading to
    another bank's agent fails at the handshake (tested with two live agents).
  - An institution with no agent has no signer (`ErrNoAgent`). The platform never signs in its place.
  - Institution agents require `TRUST_REGISTRY_ID`, since a credential is not issued unless it is
    receipted.
- **`trust_log`.** No new code was needed. Sprint 1.4 already made it root-certifiable like
  `registry_ops`, and the trust agent loads it. The receipt schema is what was missing.
- **Mutation checks.** Twelve, all caught:
  - the environment check;
  - the receipt's registry;
  - the claim commitment and duplicate claims;
  - validity order and the status-list decode and version;
  - the environment being required;
  - the `trust` name and shared agent names or addresses;
  - a directory that falls back to another institution's agent.

**Practical note on Batch 3 (receipts).**

- **`trust.Receipts.LogCredential(signed, sig)`.** Under the registry head lock (key state cannot change
  underneath), it refuses with a reason code:
  - bytes that are not a canonical, strict PortableCredential v1: `CREDENTIAL_MALFORMED`;
  - a key not in the registry: `KEY_UNKNOWN`;
  - a key that is not the issuer's `credential_signing` key: `KEY_WRONG_PURPOSE`;
  - a signature that does not verify: `SIGNATURE_INVALID`;
  - a key that is not ACTIVE or is past `valid_until`: `KEY_NOT_ACTIVE`;
  - a credential outside the key's environment: `KEY_ENV_MISMATCH`;
  - an issuer that is not ACTIVE or cannot issue: `ISSUER_NOT_TRUSTED`.
  - Only then does it append `CREDENTIAL_LOGGED` and sign the receipt with the root-certified `trust_log` key.
    A refusal leaves the log unchanged.
- **Replays.** Receipts are kept in `registry_receipts` (migration 000022), one per digest. Its trigger admits
  a receipt only beside the `CREDENTIAL_LOGGED` entry for its digest.
  - A retried request, or four at once, gets the same receipt and one entry.
  - That holds even after the key is revoked, because the position is already fixed.
- **Checks re-run from the log.** The projection re-checks every `CREDENTIAL_LOGGED`: logged once, under an
  ACTIVE key of the issuer's, while the issuer may issue.
- **Reconciliation.** The trust agent's receipt signatures join reconciliation now, not in batch 6. Otherwise
  every receipt the service signs would be reported as a signature the registry does not hold. The
  institution side (a credential signature with no receipt) remains batch 6.
- **Wiring.** A gateway with `INSTITUTION_AGENTS` requires the trust agent's `trust_log` key at start, and
  names the `trustctl` commands that create and certify it.
- **Mutation checks.** Nineteen, all caught in the end:
  - sixteen against the Go code;
  - two against the SQL trigger, each re-applying the migration;
  - one more after splitting an ambiguous pattern.
  - Two survived at first and gained tests:
    - the projection's key-state check (a forged entry naming a key not yet active);
    - the trigger's entry-type check (an entry of another type that carries a `credential_digest`).

**Practical note on Batch 4 (the issuance pipeline).** Two commits: 4a, the policy `issuance` section;
4b, the pipeline.

- **Policy.** An optional `issuance` section (09 §28.3) has four fields: `issue_credential`,
  `portable_claims`, `max_credential_age_days` (1–730) and `require_holder_binding`. `subject_token` is
  portable in dev only. The dev policy issues without holder binding, because development onboarding
  enrolls no holder reference yet.
- **Pipeline.** `credential.Issuer` runs one job per `(block_id, block_version, policy_version)`, each
  step its own unit. A worker leases due jobs (`FOR UPDATE SKIP LOCKED`) and carries each as far as it
  can: assemble, dispatch, sign, receipt, complete.
- **Assembly.**
  - Fresh 128-bit salts per claim, document and evidence; the commitments of §14.3.
  - The openings (values and salts) encrypted under the issuer's `pii` KEK, bound to the job.
  - A uniformly random free index in the institution's open status list, with a new list past 80%.
  - `valid_until` per §14.4, lineage and `supersedes` for re-issuance, and the JCS signing object — all
    in one unit with the move to `PAYLOAD_ASSEMBLED`.
- **Signing.** Through the bank's own agent. The signature must verify under the registry's key for that
  key id, which must still be ACTIVE. A valid signature by a key revoked meanwhile is kept as an orphan
  and never logged.
- **Receipt and completion.** `trust.Receipts.LogCredential` (batch 3), then, in one unit with the block
  locked: the credential row, its `ACTIVE`/`ISSUED` event, the list marked dirty, the predecessor
  `SUPERSEDED`, and the job `COMPLETED`.
- **Failure.** A refusal fails at once. An unreachable agent or trust signer backs off, up to 12
  attempts. A failed or cancelled job releases its index and destroys its disclosure key, and keeps its
  signature's digest when one was made.
- **Following the block.** Block suspension, revocation or closure cancels jobs not yet dispatched (a
  block dependent). A dispatched job re-checks the block before signing, before logging and at
  completion.
- **Wiring.** With `INSTITUTION_AGENTS` configured, the gateway runs `issuance-requests` and
  `issuance-worker` on its timer. The agent adapter tells a refusal (`NO_AGENT`, `KEY_NOT_HELD`, the
  agent's own codes) from an outage.
- **Tests.**
  - T-FR-08 (agent unreachable: retried, then FAILED, nothing signed).
  - T-FR-09 (agent refusal: FAILED at once, audited).
  - T-FR-10 (trust signer down: FAILED with the orphan digest; a refused receipt the same).
  - Also: assembly failures, holder binding, block cascades (including a suspension while the receipt
    is being logged), re-issuance in the lineage, a superseded block version, leasing across three
    workers, list rollover, and an agent whose key under the right key id is not the registered key.
  - An end-to-end test: a bank registered in the registry, its key in its own agent over mTLS, onboards
    through the gateway's API, and the gateway's timer jobs issue the credential. The bank's agent logs
    the signature under the issuance job.
- **Mutation checks.**
  - 4a: four, all caught.
  - 4b: 27; 26 caught.
  - The survivor is assembly's own block-ACTIVE check. The block cascade cancels an unassembled job
    first, so the check is a second layer.
  - It led to a test of the case beside it: a job whose block version a refresh replaced.
- **A regression, caught by the drill.**
  - Turning `agentclient`'s "key not held" into a typed error changed its message. The Sprint 1.4
    drill, which reads `trustctl`'s output, failed one check.
  - The wording is restored and pinned by a unit test.
  - `verify.sh` does not run the drills; the drills are run for each batch.

**Practical note on Batch 5 (status and lists).**

- **Statuses.** `credential.Statuses`:
  - the issuer's suspend, reinstate and revoke, each with the reasons §25.5 gives it;
  - an expiry sweep;
  - a reinstatement past validity that becomes EXPIRED, recorded as the service.
  - Every change is its event, the projection and the list marked dirty (but for expiry), in one unit.
- **Cascades.** The block dependent now carries the block's lifecycle to credentials as 02 §7.4 says
  (details in 08 §25.2). It also adds §30.9's archive guard, which Phase 1A left for the credentials to
  bring.
- **Lineage.** A re-issuance names the block's latest credential as the one it supersedes, whatever its
  state, so a credential revoked by a material change still has its successor in the lineage; only an
  ACTIVE or SUSPENDED predecessor becomes SUPERSEDED.
- **Publication.** `credential.Publisher`:
  - reads each list's bits from the status events;
  - has the bank's agent sign with its `status_signing` key;
  - anchors via `trust.Log.AnchorStatusListIn` in one unit with the stored version;
  - publishes on change and on a 15-minute heartbeat; a failed list waits 5 minutes.
  - The gateway runs it, and the expiry sweep, on its timer.
- **Migration 000023.**
  - `credentials.suspension_id`: the block suspension that suspended it.
  - `status_lists.publish_after`: backoff after a failed publication.
- **Tests.**
  - Issuer changes and their refusals.
  - Expiry: reinstatement and the sweep, leaving live credentials alone.
  - Every cascade: an issuer's suspension surviving the block's; archive refused, then allowed; purge
    shredding.
  - A material change revoking and the lineage continuing.
  - Publication: signed, anchored and verified as a relier will; the SUPERSEDED bit; the heartbeat; a
    missing key backing off; a change mid-publication not lost.
  - Anchoring refusals, including a key revoked after signing.
  - Forged anchoring entries.
  - The end-to-end test now also sees the gateway publish the credential's list, signed in the bank's
    agent.
- **Mutation checks.** 31: 28 caught, 3 layered survivors.
  - The cascade's check that a reinstatement ends this suspension. The query already selects only
    cascade-suspended credentials, and a block has one suspension at a time.
  - The publisher's own check of the agent's signature, which the registry repeats.
  - The anchor's check that the issuer is not revoked: revoking an institution revokes its keys, which
    is refused first.
  - One mutation (the archive guard) first survived because the test archived an ACTIVE block, which
    the block machine refuses by itself; a test now closes the block first.

**Practical note on Batch 6 (API and receipt reconciliation).**

- **Routes.**
  - §34.2 C: `POST /verification-sessions/{id}/issuance-jobs`, `GET /issuance-jobs/{id}`,
    `GET /credentials/{id}` and its `/suspend · /reinstate · /revoke`.
  - §34.2 H: `GET /trust/status-lists/{issuer}/{list}`, which returns the whole list and has no per-index
    route.
  - Three authorization actions for `issuer_admin` with `can_issue`.
- **Envelopes and receipts.** Returned as exact base64url bytes.
- **Tenant scoping.** A request for another tenant's session is now not-found rather than a refusal, like
  every tenant-owned object. The BOLA suite covers all six routes, against a real job and credential and
  an intruder that may issue, so the answer comes from ownership rather than a missing capability.
- **Explicit issuance.** An `issuance` section makes a policy issue; `issue_credential` makes it
  automatic. The timer's sweep takes auto-issuing policies only; the API serves the rest.
- **Reconciliation (T-SIG-15 complete).** An institution's agent log is compared with the
  `CREDENTIAL_LOGGED` and `STATUS_LIST_PUBLISHED` entries in its name:
  - an entry its agent never signed is critical;
  - a credential signature never logged is critical, or a warning when it is one of the issuer's recorded
    orphans.
- **Test support.** `testenv` shares the in-process agents and wires issuance (`Issuing`). The API test
  world issues, and the credential tests use the same agents.
- **Tests.** The API flow end to end: request, read, verify the envelope under the bank's key, change
  status, and read the list from another tenant. Also BOLA, authorization and capability, reconciliation
  of receipts and lists, a manual policy issuing on request, and the sweep's policy filter.
- **Mutation checks.** Twelve, all caught.

**Practical note on Batch 7 (the isolated verifier).**

- **Packages.**
  - `internal/snapshot`: dependency-free values, and the §21.2 entry hash for consistency proofs.
  - `internal/verifier`: V1–V10, status and validity.
  - `trust.SnapshotProvider`: the relier's registry verification, outside the verifier.
- **The verifier's own state.** The last checkpoint it accepted (rollback and fork detection) and the
  newest version of each list it has seen (list rollback).
- **Issuer capability by position.** The first design of the snapshot carried an institution's current
  `can_issue`. That would have invalidated every credential of an issuer revoked today, including those
  logged long before, which the design leaves to relier policy. The snapshot now carries the capability's
  history, and V4 reads it at the receipt's position.
- **Tests.**
  - The verifier's own tests build their world from keys and bytes alone (they may not import the domain
    either).
  - They cover T-SIG-02 (any byte), -03, -04, -05 (rotation), -06 (compromise window by position),
    -07 (receipts), -08 (non-canonical, duplicate keys, floats, escapes, non-NFC), -09 (rollback, forks,
    unproven growth), -10, -11 and -12 (another context).
  - Also V4 by position, snapshot freshness and signature, status (anchoring, key window, freshness,
    rollback, the list and issuer being the credential's) and validity tolerance.
  - Integration tests run the real pipeline: Bank A issues; Bank B's provider snapshots the real
    registry; the verifier answers VALID and ACTIVE, then REVOKED after revocation. A planned rotation
    leaves the old credential VALID, and a declared compromise makes the new key's credential SUSPECT
    while the old stays VALID.
  - T-SIG-16: depguard, plus a dependency-closure test.
- **Mutation checks.** 42.
  - 37 caught, after four gaps gained tests (another context with the right type, an unknown schema
    version, two lists under one anchored version, and the wrong-size checkpoint case).
  - Five survive as equivalent or layered:
    - a failed checkpoint signature leaves nothing to parse;
    - the accepted checkpoint only ever grows;
    - the entry hash already covers each link's position;
    - the head hash already covers the tree size;
    - an institution's revocation position already covers its lost capability.

## Decisions Recorded Up Front

| Topic | Decision |
|---|---|
| Reaching institution agents | The gateway takes `INSTITUTION_AGENTS=<institution_id>=<agent name>@<https url>,…`. Each connection verifies that institution's agent certificate (`signing-agent-<name>`), so one bank's agent cannot answer for another. An institution without an agent cannot issue |
| Who signs receipts | The trust agent's `trust_log` key, root-certified exactly as `registry_ops` is. A receipt is signed only after the registry has verified the issuer's signature: the log records only validly signed credentials |
| What the registry holds | `CREDENTIAL_LOGGED{credential_digest, issuer_institution_id, key_id, credential_schema_version}`. No subject data, no claims, no commitments |
| Where the verifier's inputs come from | The verifier imports only a dependency-free snapshot package: institutions and keys with their lifecycle positions, the platform keys' windows, the checkpoint. A snapshot provider outside the verifier builds it from a verified registry. This follows 01 §5.5: "the verifier receives a snapshot and status-list bytes as values" |
| Evidence basis | Phase 1B issues `DIRECT_VERIFICATION` only. `RELIANCE`-basis issuance (§14.6) is refused until P1.11, and then allowed only by explicit policy |
| Holder binding | `ISSUER_ENROLLED_FACE_1TO1` from the block's ACTIVE holder biometric reference, when policy requires it. Without an ACTIVE reference, issuance is refused, not issued unbound |
| Status-list privacy | Indexes are uniformly random among unused ones. Lists are served whole. The per-index endpoint stays forbidden (12 §34.3) |
| `STATUS_LIST_PUBLISHED` | Adds `key_id` to §21.2's fields, so the log says which key vouched for each list version |
| Document commitments | Over each document material's keyed digest, not a plain SHA-256: issuance may open `pii` keys only (07 §22.7), and an unkeyed document hash would correlate customers across institutions. Recorded in 04 §14.7 |
| Liveness | Not in this sprint. Before P1.12 (Sprint 1.8), ask the product owner for the liveness engine's current path |

## Definition of Done (Sprint 1.5)

- [ ] Every batch merged with CI green
- [ ] Issuance Job and Credential machines in the conformance suite
- [ ] T-SM-11, T-TR-25, T-FR-08…10, T-SIG-02…12, T-SIG-15 (receipts), T-SIG-16 green
- [ ] A reviewed pass against the design (04 §14, 06 §20.4, 08 §25, 10 §30.12–30.13, 11 §33) before the sprint is called done
- [ ] `docs/phase-status.md` and this plan updated as built

## Out of Scope

- The holder channel, consent, transfer and delivery (P1.9, P1.10 — Sprint 1.6).
- Reliance-basis issuance and reliance links (P1.11 — Sprint 1.7).
- HPKE delivery, institution-held issuance approval, rotation-delay enforcement (Phase 2).
- Unlinkable presentation (Phase 5).
