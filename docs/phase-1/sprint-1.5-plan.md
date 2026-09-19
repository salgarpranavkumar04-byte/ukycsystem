# Sprint 1.5 Plan — Issuance, Status Lists and the Isolated Verifier (P1.7, P1.8)

_Status: BUILT, awaiting PR and CI (started and built 2026-09-19). Phase 1B, second sprint. Builds on Sprint 1.4
(trust registry and signing agents), branch `feature/phase-1b-sprint-1.5-issuance-verifier`, stacked on the
Sprint 1.4 branch until that merges._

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
| 8 | Gate 1B items 2, 11 | ✅ **Drills, docs, review.** A committed drill: Bank A issues through its agent; Bank B's verifier accepts the credential; revocation, a planned key rotation, and a declared compromise (`SUSPECT`) each change the verdict as designed. Mutation checks. Docs as built. Sprint review and retrospective, including a pass against the design before it is called done. The pass found five gaps, all built here (below) |

**Practical note on Batch 1 (foundations).**

- **Machines.** `internal/domain/credential` holds the Issuance Job (§30.12) and Credential (§30.13)
  machines, and the conformance suite checks both: 15 machines now.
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

**Practical note on Batch 8 (drills, docs, review).**

- **The drill.** `scripts/drills/issuance.sh` runs the real binaries as separate processes: the gateway with
  its stand-in providers, a trust agent holding `registry_ops` and `trust_log`, and Bank A's and Bank B's
  own agents.
  - Bank A onboards a customer over the API, and the gateway's timer issues the credential through Bank A's
    agent.
  - Bank B verifies it from outside with `trustctl credential verify`, reading nothing but the registry's
    API: VALID, its list anchored and ACTIVE, within validity.
  - A planned rotation leaves it VALID. A CDD refresh re-issues under the new key and supersedes it.
  - A declared compromise of the new key makes the new credential SUSPECT, and the first stays VALID.
  - A revocation shows REVOKED in the next list.
  - One changed character is INVALID, and a dev credential shown to a test verifier is INVALID.
  - The registry verifies against the pinned root, and both agents' logs reconcile clean.
- **`trustctl credential verify`.** It keeps the verifier's state (`--state`, a 0600 file), so a rollback
  between runs is refused.
  - `trust.SnapshotAt` builds the snapshot from a checkpoint and the entries it covers, wherever they were
    read. Entries past the checkpoint stay out.
  - `Verifier.State`/`Restore` carry the last accepted checkpoint and list versions, and never move back.
- **The design pass (below).** Five gaps against §30.10 and §30.12, each now built and tested:
  - The signed step stored no `agent_counter`. `Signers.Sign` now returns the agent's counter with the
    signature, and the job stores it; the end-to-end test matches it to the agent's own log line.
  - An institution's explicit request was not answered at once (§30.12: "422 with reason"). It now is, for
    an issuer that may not issue, a missing key and a missing holder reference. A request for a job that
    already exists still returns it.
  - Assembly had no budget of its own (`WORKER(5)`). It now has one.
  - The retry budget was about 5 h, not the design's 24 h. It is now 33 attempts, about a day.
  - §30.10's REVOKED row (credentials bound to a revoked reference → REVOKED) and Phase 1A's forward note (a
    closed block's reference is kept until its credentials end) were not built. Migration 000024 records
    each credential's reference.
    - A consent dependent revokes bound credentials when enrollment consent is withdrawn.
    - A closed block keeps a reference a live credential needs, and archiving ends it.
    - Completion refuses a reference revoked while the job was being signed.
- **A simplification.** `SnapshotProvider.Latest` repeated `SnapshotAt`'s check that the registry is not
  behind the verifier, so a mutation of either copy survived. The copy in `Latest` is gone.
- **Mutation checks.** 27, all but two caught.
  - The first pass caught 15 of 15. One of them was at first "caught" only by a compile error, and was
    rerun as a mutation that compiles.
  - A second pass over the holder-reference work: 12, with one survivor that was a missing test (a
    revoked block with a live bound credential), now written.
  - Two survive as equivalent or layered:
    - the consent dependent's type filter (only an enrollment consent can back a reference);
    - the validity term in the close check (archive ends such a reference anyway).
- **The drill found a timing assumption.** The first full run waited 60 s for a relier to see the
  compromise. A relier sees it only once a checkpoint covers it: within the 60 s interval plus the sweep
  that issues it. The drill now allows 90 s, as its other steps do.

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

- [ ] Every batch merged with CI green. Every commit is verified locally with `verify.sh`; the branch is
      stacked on Sprint 1.4's, whose PR and CI are still pending
- [x] Issuance Job and Credential machines in the conformance suite
- [x] T-SM-11, T-TR-25, T-FR-08…10, T-SIG-02…12, T-SIG-15 (receipts), T-SIG-16 green
- [x] A reviewed pass against the design (04 §14, 06 §20.4, 08 §25, 10 §30.12–30.13, 11 §33) before the sprint is
      called done. It found five gaps, built in batch 8; the rest is built or deferred below with a reason
- [x] `docs/phase-status.md` and this plan updated as built

## Sprint Review

**Delivered (2026-09-19):** all eight batches. Commits `73be3d5` (plan), `d4caacf`, `442c758`, `a4c2562`,
`e553cf9`, `9b159ff`, `ca4fc50`, `55b61aa`, `4a356fe`, and the batch 8 commit.

- **The sprint goal is met.** Bank A issues a credential that Bank B checks without trusting the platform's
  word for anything but freshness:
  - signed in Bank A's own agent;
  - receipted in the registry;
  - its status in an issuer-signed, anchored list;
  - verified by a verifier that imports neither the domain nor the database, over bytes Bank B read from
    the registry's public API.
- **What an institution can do now.** Issue on its policy, automatically or on request; read its jobs and
  credentials; suspend, reinstate and revoke; publish its lists. It can also reconcile its agent's log
  against the registry, credentials and lists included.
- **What a relier can do now.** Verify a credential from outside, with rollback protection that survives a
  restart.
- **Scale.**
  - 24 migrations; 44 API routes.
  - 15 state machines in the conformance suite.
  - 44 packages in the standard run (683 tests) and 38 tests under the dev tag.
  - Two process drills: the trust registry (25 checks) and issuance (23 checks).
- **Mutation checks this sprint.** 181 across the batches. Every survivor was either a missing test, now
  written, or recorded as a second layer of the same control or an equivalent mutation.

**The pass against the design.** Section by section, every row and field: built, or deferred with a
reason.

| Section | Result |
|---|---|
| §30.12 Issuance Job, all nine rows | Built. The pass found four gaps, built in batch 8: `agent_counter` not stored; no 422 for an institution's request; no assembly budget; a 5 h retry budget, not 24 h. "Agent dedupes on `job_id`" is Ed25519's determinism (batch 4 note). "Alert when a signature exists without a credential": the orphan digest is recorded, and reconciliation reports it (a warning when known, critical otherwise). Pushing alerts is Phase 2 observability, as Sprint 1.4 recorded. "Or issuer cancels": the machine allows it, but §34.2 C has no cancel route, so no API; left for the design to decide (backlog) |
| §30.13 Credential, all seven rows | Built: issuance, suspend, reinstate (EXPIRED past validity), revoke from four states, supersede, expire. Each is an event, the projection and the list marked dirty. **Deferred:** "notice" to reliers, because there are no reliers to notify until reliance links (P1.10–P1.11, Sprints 1.6–1.7). Also deferred: "open authorizations → INVALIDATED", because authorizations arrive with the transfer (P1.9–P1.10, Sprint 1.6) |
| §30.10 Holder Biometric Reference, where it touches credentials | The pass found this missing, and batch 8 built it: a revoked reference revokes its bound credentials; a closed block keeps a reference its credentials need; completion refuses a reference revoked meanwhile. Phase 1A's forward note had asked for the second |
| 04 §14.1–14.4 | Built: two records, PortableCredential v1, salted commitments, the validity minimum. Deviation, recorded: document commitments use the keyed material digest |
| 04 §14.5 re-issuance | Built: material change, non-material refresh, compromise (re-verify, then revoke or supersede), rotation (unchanged). **Deferred:** re-issuance on holder re-enrollment. No re-enrollment path exists: enrollment is admitted only in an INITIAL session into a PROVISIONAL block (migration 000014). When one is designed, its issuance continues the lineage as any re-issuance does |
| 04 §14.6 reliance basis | Refused until P1.11 (decision recorded up front) |
| 04 §14.7 flow | Built as written |
| 06 §20.4 V1–V10 and the output contract | Built (batch 7), and run from outside in batch 8 |
| 08 §25.1–25.2, §25.5 | Built: status events, projection, lists, reasons. **Deferred:** notices; transfer `INCONCLUSIVE` on a revoked reference (Sprint 1.6) |
| 08 §25.3–25.4 | Point-of-reuse checks belong to the transfer (Sprint 1.6). Nothing is cached in Valkey, so the cache rule holds trivially |
| 08 §25.6 | Unmeasured by design (Phase 6). Publication runs within the publisher's tick; the drill sees a revocation within 90 s |
| 11 §33.2 `ukyc_verifier` | The role and its grants exist. **Deferred:** a login DSN and a separate pool. No relier verification runs inside the gateway until the transfer (Sprint 1.6); until then `trustctl` verifies over the API |
| 11 §33.3 catalogue | Built. Recorded deviations: `credential_disclosures` and `status_list_allocations` are keyed by job, because both are written at assembly, before the credential exists, and are released if the job fails; `score_result_id` is reached through `decision_id`; list versions are a separate table; `holder_reference_id` is added (batch 8) |
| 11 §33.4 K1, K2 | Built by trigger, and extended in batch 8 to the holder binding |
| 12 §34.2 C, H | Built: six routes and the list route. No per-index route |

- **Defects found in code already committed.**
  - `agent_counter` was never stored (batch 4b).
  - The retry budget was a quarter of the design's (batch 4b).
  - An institution's request was answered by a later FAILED job rather than a 422 (batch 6).
  - `SnapshotProvider.Latest` duplicated a check (batch 7).
  - Found by the drill: `agentclient`'s changed error message broke the Sprint 1.4 drill (batch 4b).
- **Carried forward, recorded rather than hidden.**
  - Notices to reliers, and authorizations invalidated by revocation (Sprint 1.6–1.7).
  - A cancel route for the issuer (design decision, backlog).
  - Re-issuance on holder re-enrollment (no re-enrollment path yet).
  - `ukyc_verifier`'s own login (Sprint 1.6).
  - The gateway's wiring of the credential consent dependent is not tested on its own. `testenv` wires it
    the same way, and the credential tests use that wiring.
  - `trustctl credential verify` has no unit tests of its own; the drill covers it.

## Retrospective

- **What went well.**
  - The pass against the design was done before calling the sprint done, as Sprint 1.4's retrospective
    asked. It found five gaps in committed code, and all five are built.
  - The verifier's isolation held under test: a mutation that imports the domain fails depguard, and so
    does one that reaches it through a dependency.
  - Running Bank B's verifier as a separate process over the public API proved what the in-process tests
    could only claim: nothing but bytes crosses to the relier.
  - Mutation survivors kept pointing at real gaps (a restore from a non-empty older state, entries past the
    checkpoint, a revoked block with a live bound credential), and each gained a test.
- **What went badly.**
  - My first list of deferrals put the holder-reference cascade in Sprint 1.6 without reading §30.10's
    row. The row's DB effect lands on credentials, and Phase 1A's own note pointed it at Phase 1B. The
    pass read the new machines' tables, but not the effects other machines' tables have on the new
    aggregates.
  - The issuance drill failed its first two runs on its own assumptions: a policy without a CDD-refresh
    context, then a 60 s wait for a checkpoint-bounded view. Each run takes minutes.
  - One mutation counted as caught had only failed to compile. The script flagged it, and it was rerun.
  - Sprint 1.4's branch still has no CI run. Sprint 1.5 is stacked on it, so two sprints of work await one
    CI result.
- **Change for the next sprint.**
  - In the design pass, search every state table for effects on the sprint's new aggregates (their names
    across §30), not only their own tables. Follow every "Phase 1B …" forward note in earlier sections.
  - Open the Sprint 1.4 and 1.5 PRs and get CI green before Sprint 1.6 starts.
  - Before P1.12 (Sprint 1.8), ask the product owner for the liveness engine's current path.

## Out of Scope

- The holder channel, consent, transfer and delivery (P1.9, P1.10 — Sprint 1.6).
- Reliance-basis issuance and reliance links (P1.11 — Sprint 1.7).
- HPKE delivery, institution-held issuance approval, rotation-delay enforcement (Phase 2).
- Unlinkable presentation (Phase 5).
