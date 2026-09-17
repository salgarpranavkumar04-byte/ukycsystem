# ADR-015: Immutable Historical Credentials

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1B
- **Related:** [04 §14.5](../04-credential-and-presentation.md#145-immutability-and-re-issuance), [10 §30.12](../10-state-machines.md#3012-issuance-job), [10 §30.13](../10-state-machines.md#3013-credential)

## Context

Transfers must not rewrite the original score, decision, liveness, timestamps, OVD results or signature.
The baseline declares immutability but also defines `credential_versions` and in-row status mutation, and
lets unsigned "DRAFT" credential rows exist ([00 H2](../00-baseline-critique.md#b-high-findings)).

## Decision

- A credential row exists only after signature **and** receipt, created by a completed Issuance Job.
- Signed bytes, signature and receipt are immutable, enforced by trigger and DB role.
- Status is an append-only `credential_status_events` stream plus issuer-signed status lists; the row status is a projection.
- Re-issuance creates a new `credential_id` in the same `credential_lineage_id`, with `supersedes`. There is no `credential_versions` table.
- Transfers create their own records and evidence; they never modify credentials.

## Consequences

- **Positive:** historical proof is stable; no unsigned credential can be read as usable.
- **Negative:** re-issuance on CDD changes produces more credentials and status-list entries.
- **Neutral:** lineage gives continuity for reliance links.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Versioned credential rows | Ambiguous "version 2 of a signed artefact" |
| Credential row created in DRAFT | Risk of exposing unsigned rows |
