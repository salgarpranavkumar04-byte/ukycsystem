# uKYC Phase 1 — End-to-End Flows and Failure Recovery

> **Status:** Accepted 2026-09-16 — implementation baseline. See [README](README.md). State names: [10-state-machines.md](10-state-machines.md).
> Diagrams show the happy path unless labelled; every alternative ends in an explicit terminal state listed in §39.

## 36. Initial KYC Sequence Diagram

Flow A. Customer → Bank A → Verification Session → OVD → OVD verification → initial liveness →
identity match → evidence → scoring boundary → policy → Identity Block → credential → Bank A signature
→ ACTIVE credential.

```mermaid
sequenceDiagram
  autonumber
  actor C as Customer
  participant BA as Bank A channel
  participant API as uKYC API
  participant ORC as Verification orchestrator
  participant DL as DigiLocker-like stand-in
  participant LP as Liveness and match provider
  participant UA as UIDAI-like stand-in
  participant POL as Gates, scoring, policy
  participant IBS as Identity Block service
  participant ISS as Issuance service
  participant AG as Signing agent (Bank A)
  participant TS as Trust signer
  participant PG as PostgreSQL

  C->>BA: start onboarding
  BA->>API: POST /verification-sessions (ONBOARDING_FULL/INITIAL, Idempotency-Key)
  API->>PG: session CREATED, block PROVISIONAL, plan frozen
  API-->>BA: session_id
  BA->>API: POST /consents (SOURCE_DOCUMENT_FETCH, BIOMETRIC_AUTH, BIOMETRIC_REUSE_ENROLLMENT)
  BA->>API: POST /ovd-sources (PAN, DRIVING_LICENCE)
  API->>DL: fetch signed documents
  DL-->>API: ukyc/source-document/v1 (issuer-signed)
  API->>PG: OVD RECEIVED, raw material STAGED_ENCRYPTED, session DOCUMENT_PENDING, checks REQUESTED
  ORC->>PG: claim checks (SKIP LOCKED)
  ORC->>ORC: SourceDocumentVerifier, integrity, expiry
  ORC->>PG: evidence PASS x3, OVD VERIFIED, session DOCUMENT_VERIFIED then LIVENESS_PENDING, challenge ISSUED
  BA->>API: POST /capture-challenges then POST /captures (challenge-bound)
  ORC->>LP: liveness evaluate (context INITIAL_KYC)
  LP-->>ORC: signals, assertions, provenance (no decision)
  ORC->>PG: LIVENESS evidence PASS (thresholds-v0), session LIVENESS_VERIFIED then IDENTITY_PENDING
  ORC->>LP: verify-1to1 (LIVE_TO_DOCUMENT_PHOTO, same capture)
  LP-->>ORC: similarity signal, same_frames_as_liveness=true
  ORC->>UA: authenticate (txn_id, nonce)
  UA-->>ORC: signed yes, echoes txn_id and nonce
  ORC->>LP: templates extract (enrollment consent GRANTED)
  LP-->>ORC: template (not persisted by provider)
  ORC->>PG: IDENTITY_MATCH PASS, BIOMETRIC_AUTH PASS, DUPLICATE_CHECK PASS, SANCTIONS PASS, reference ENROLLED (C4)
  ORC->>PG: session IDENTITY_VERIFIED
  ORC->>POL: EvaluateGates
  POL-->>ORC: all PASS
  ORC->>PG: session SCORING, features
  ORC->>POL: score (score-stub-v0) then Decide (policy-v1.0.0)
  POL-->>ORC: ScoreResult GENERATED, Decision VERIFIED
  ORC->>PG: session DECISION_MADE
  ORC->>IBS: apply VERIFIED effects
  IBS->>PG: block ACTIVE v1 (C3), reference ACTIVE, raw material RETAINED, issuance job REQUESTED, session VERIFIED
  ISS->>PG: job PAYLOAD_ASSEMBLED (salts, commitments, C5, status index, signing object)
  ISS->>AG: POST /v1/sign (ctx ukyc/credential/v1, job_id) over mTLS
  AG->>AG: context and schema check, signing log append
  AG-->>ISS: Ed25519 signature, key_id, agent_counter
  ISS->>PG: job RECEIPT_PENDING
  ISS->>TS: log credential digest
  TS->>TS: verify Bank A signature, append CREDENTIAL_LOGGED at log_seq
  TS-->>ISS: issuance receipt
  ISS->>PG: credential ACTIVE (signed bytes, sig, receipt), status event, job COMPLETED
  Note over PG: every step above also wrote domain event, audit record, outbox row in the same transaction
```

**Alternatives** (all explicit; see §39): document gate FAIL → `DECISION_MADE` / `REJECTED`
(`NOT_SCORED`); provider UNKNOWN → retries → `INSUFFICIENT_EVIDENCE` → `MANUAL_REVIEW`; duplicate
`lookup_index` → `MANUAL_REVIEW`; signing agent unavailable → job stays `SIGNATURE_PENDING` (never an
unsigned credential); trust signer unavailable → `RECEIPT_PENDING` retries.

## 37. Credential Transfer Sequence Diagram

Flow B. Bank B → credential request → customer consent → fresh liveness → holder match → Bank A key
lookup → Bank B verifies Bank A signature → validity/revocation → Bank B policy → authorization →
delivery. Verification is performed **before** consent capture and biometrics (principle N1).

```mermaid
sequenceDiagram
  autonumber
  actor H as Holder
  participant BB as Bank B (relier)
  participant BA as Bank A channel (issuer)
  participant API as uKYC API
  participant HC as Holder channel
  participant CTS as Transfer orchestrator
  participant VER as Verifier module (isolated)
  participant LP as Liveness and match provider
  participant KP as KeyProvider
  participant TS as Trust signer
  participant DLV as Delivery service
  participant PG as PostgreSQL

  BB->>API: POST /credential-transfer-sessions {purpose, requested_claims, min_assurance, rp_nonce}
  API->>PG: transfer REQUESTED, request code ISSUED
  API-->>BB: presentation_id, request_code
  BB-->>H: shows QR or code
  H->>HC: POST /holder/sessions (request_code)
  HC->>PG: transfer HOLDER_ENGAGED, holder session ENGAGED
  H->>BA: authenticate in Bank A app, ask to share
  BA->>API: POST /credentials/{id}/share-codes
  API-->>BA: share_code (issuer learns nothing about Bank B)
  BA-->>H: share_code
  H->>HC: POST credential-selection (share_code)
  HC->>PG: transfer CREDENTIAL_SELECTED
  CTS->>VER: verify(credential bytes, trust snapshot at checkpoint, status list)
  VER->>VER: V1-V10 strict JCS, key_id resolved in registry, Ed25519 over Bank A key, receipt log_seq inside key window
  VER-->>CTS: authenticity VALID
  CTS->>PG: evidence CREDENTIAL_AUTHENTICITY PASS, transfer ISSUER_SIGNATURE_VERIFIED
  CTS->>PG: read latest status-list pointer, status ACTIVE, validity window, assurance
  CTS->>PG: evidence CREDENTIAL_VALIDITY PASS, transfer CREDENTIAL_VALIDATED, consent REQUESTED
  H->>HC: GET consent (platform-rendered text, digest)
  H->>HC: POST consent CAPTURE (digest)
  HC->>PG: consent CAPTURED, transfer CONSENT_CAPTURED
  H->>HC: POST challenges
  HC->>PG: challenge ISSUED (nonce, visual code, sequence, consent digest), transfer HOLDER_VERIFICATION_PENDING
  H->>HC: POST captures (challenge_id, nonce, capture digest, media)
  CTS->>LP: liveness evaluate (CREDENTIAL_PRESENTATION, challenge)
  LP-->>CTS: signals, challenge_observed, single_face_throughout, face_track_id, frames_digest
  CTS->>CTS: thresholds-v0 gives LIVENESS PASS
  CTS->>KP: unwrap Bank A biometric reference (purpose HOLDER_MATCH, guarded)
  KP-->>CTS: template in memory only
  CTS->>LP: verify-1to1 (LIVE_TO_REFERENCE_TEMPLATE, same capture, expected frames_digest)
  LP-->>CTS: similarity signal, same_frames_as_liveness=true
  CTS->>CTS: thresholds-v0 gives HOLDER_MATCH PASS, zero template buffer
  CTS->>PG: evidence LIVENESS and HOLDER_MATCH (same capture_id), challenge REDEEMED, consent GRANTED, transfer HOLDER_VERIFIED
  CTS->>PG: Bank B pre-disclosure policy ACCEPT, transfer PRE_DISCLOSURE_ACCEPTED
  CTS->>PG: re-check status, key window, consent GRANTED (PostgreSQL only)
  CTS->>TS: sign presentation receipt (audience Bank B, rp_nonce, capture, consent)
  TS-->>CTS: presentation receipt
  CTS->>PG: authorization ISSUED, consent CONSUMED, evidence CONSUMED, transfer AUTHORIZED
  DLV->>PG: delivery AVAILABLE, transfer DELIVERY_PENDING
  BB->>API: POST delivery:retrieve
  DLV->>PG: release re-check (authorization, consent not WITHDRAWN, status, key)
  DLV->>KP: unwrap Bank A disclosures (purpose MATERIALIZATION), wrap new DEK under Bank B KEK
  DLV->>PG: delivered_claims (C6), delivery MATERIALIZED, authorization EXERCISED, transfer DELIVERED
  DLV-->>BB: credential envelope, disclosed name/value/salt, presentation receipt, holder verification summary
  BB->>BB: recompute salted commitments against Bank A-signed credential, check receipt audience and rp_nonce
  BB->>API: POST /verification-sessions (ONBOARDING_REUSE, presentation_id), continues in §38
```

## 38. Graph Traversal Sequence

Flow C. Request → purpose → authorization → consent → graph lookup → authorised edge → minimal
disclosure → referenced credential/evidence where permitted. In Phase 1 the "graph lookup" is limited to
the relier's own links and the platform router ([02 §8.6](02-identity-blocks-and-reliance-graph.md#86-traversal)).

```mermaid
sequenceDiagram
  autonumber
  participant BB as Bank B (relier)
  participant API as uKYC API
  participant ORC as Verification orchestrator (Bank B tenant)
  participant RL as Reliance service
  participant RT as Platform router
  participant BA as Bank A (issuer)
  participant PG as PostgreSQL

  BB->>API: POST /verification-sessions (ONBOARDING_REUSE/CLAIMS, presentation_id)
  API->>PG: guard transfer DELIVERED and audience Bank B and purpose matches, session CREATED, block PROVISIONAL
  ORC->>PG: CREDENTIAL_REUSE_INTAKE check, SANCTIONS check
  ORC->>ORC: intake verifies receipts, presentation receipt audience, commitments vs disclosed claims
  ORC->>PG: evidence CREDENTIAL_REUSE PASS, session REUSE_EVIDENCE_VERIFIED, SCORING, DECISION_MADE (VERIFIED by Bank B policy)
  ORC->>RL: apply VERIFIED effects
  RL->>PG: G3 lookup of existing link for (Bank B block, issuer_lineage_ref) in own tenant only
  alt no existing link
    RL->>PG: block ACTIVE, reliance link ACTIVE + basis, router map row (platform tenant), session VERIFIED
  else existing link
    RL->>PG: append basis, extend reliance_valid_until
  end
  Note over BA,PG: Bank A tenant receives no event, no count, no relier identity

  BB->>API: GET /reliance-links?block_id=own
  API->>PG: tenant-scoped query (G1)
  API-->>BB: own links only

  Note over BB,API: Enumeration attempts
  BB->>API: GET /identity-blocks/{Bank A block_id}
  API-->>BB: 404 NOT_FOUND (identical to non-existent)
  BB->>API: GET /identity-blocks/{own}/relationships
  API-->>BB: 404 (route does not exist)

  Note over BA,RT: Later, issuer status change
  BA->>API: POST /credentials/{id}/revoke (reason ISSUER_REVOKED)
  API->>PG: status event REVOKED, list dirty, outbox CredentialRevoked
  RT->>PG: consume outbox, resolve issuer_lineage_ref to link ids (G4, internal)
  RT->>PG: insert UPSTREAM_CREDENTIAL_REVOKED notice in Bank B tenant, link SUSPENDED per Bank B policy
  Note over BA,RT: router writes nothing into Bank A tenant
  BB->>API: GET /notices
  API-->>BB: UPSTREAM_CREDENTIAL_REVOKED (reason_class ISSUER_REVOKED)
```

## Flow D Key Compromise

Compromise → detection → key revoke → trust registry update → issuance impact → historical credential
verification → incident audit. Procedure: [06 Key Compromise Procedure](06-signatures-trust-registry-keys.md#key-compromise-procedure).

```mermaid
sequenceDiagram
  autonumber
  participant REC as Reconciliation job
  participant AG as Signing agent (Bank A)
  participant BA as Bank A admin
  participant GOV as Trust governance
  participant TS as Trust signer
  participant ISS as Issuance service
  participant CRS as Credential service (Bank A)
  participant RT as Platform router
  participant BB as Bank B verifier
  participant PG as PostgreSQL

  REC->>AG: GET /v1/signing-log?after=last
  REC->>PG: compare with CREDENTIAL_LOGGED receipts for key A-CS-2026A
  REC->>REC: signature 88412 has no receipt, receipt log_seq 104990 has no signing-log entry
  REC->>PG: integrity alert KEY_COMPROMISE_INDICATOR (audit)
  REC-->>BA: alert
  BA->>AG: disable key locally (fail closed)
  BA->>GOV: declare compromise, estimate compromised_since_log_seq = 104700
  GOV->>TS: KEY_REVOKED{COMPROMISED, compromised_since_log_seq 104700} with institution co-sign
  TS->>PG: append entry at log_seq 105120, key REVOKED, checkpoint
  PG-->>ISS: SigningKeyRevoked event
  ISS->>PG: jobs on key in SIGNATURE_PENDING or RECEIPT_PENDING become FAILED(KEY_REVOKED) and re-queue
  BA->>TS: emergency KEY_REGISTERED (PoP + admin co-sign), GOV KEY_ACTIVATED
  CRS->>PG: classify credentials by receipt log_seq, below 104700 VALID, 104700 to 105119 SUSPECT, at or above 105120 none possible
  CRS->>PG: SUSPECT credentials re-verified and SUPERSEDED by re-issue, or REVOKED
  RT->>PG: ISSUER_KEY_COMPROMISE_NOTICE to reliers of affected lineages (no relier identity to Bank A)
  BB->>BB: next snapshot, V9 marks window credentials SUSPECT, policy rejects new presentations
  Note over BB: credentials receipted before 104700 still verify VALID (historical verification preserved)
  GOV->>PG: incident record, later KEY_COMPROMISE_WINDOW_REVISED if investigation narrows window
```

## Flow E Holder Mismatch

Valid credential + live person + mismatch → reject transfer.

```mermaid
sequenceDiagram
  autonumber
  actor P as Person B (presenter)
  participant BB as Bank B
  participant HC as Holder channel
  participant CTS as Transfer orchestrator
  participant LP as Liveness and match provider
  participant PG as PostgreSQL
  participant BA as Bank A channel

  Note over P,HC: Person B holds Person A's share code (phished or coerced)
  P->>HC: redeem request code, redeem share code
  CTS->>PG: ISSUER_SIGNATURE_VERIFIED, CREDENTIAL_VALIDATED (credential genuinely valid)
  P->>HC: capture consent, obtain challenge, upload capture of own live face
  CTS->>LP: liveness evaluate
  LP-->>CTS: challenge observed, single face, live signals
  CTS->>CTS: LIVENESS PASS
  CTS->>LP: verify-1to1 against Person A reference (same frames)
  LP-->>CTS: low similarity
  CTS->>CTS: HOLDER_MATCH FAIL
  CTS->>PG: evidence LIVENESS PASS and HOLDER_MATCH FAIL (same capture_id), challenge REDEEMED
  CTS->>PG: consent REVOKED(SESSION_FAILED), transfer HOLDER_MISMATCH (terminal), lineage failure counter +1
  CTS-->>HC: holder sees "verification did not match the credential holder"
  BB->>CTS: GET projection
  CTS-->>BB: NOT_COMPLETED, coarse_reason HOLDER_VERIFICATION_NOT_PASSED
  alt lineage failures reach 5 in 24h
    CTS->>PG: HOLDER_VERIFICATION_LOCK on lineage for 24h
    CTS->>BA: notice HOLDER_VERIFICATION_LOCK (no relying-party identity)
  end
  Note over PG: no authorization, no delivery, no link, credential unchanged
```

## Flow F False Identity Link

Link → evidence review → suspend → investigate → revoke → audit.

```mermaid
sequenceDiagram
  autonumber
  actor A as Person A (real holder)
  participant HC as Holder channel
  participant BA as Bank A
  participant BB as Bank B (relier)
  participant GOV as Trust operations
  participant RL as Reliance service
  participant PG as PostgreSQL

  Note over BB,PG: Link L exists (Bank B block to Bank A lineage), created from a transfer that later proves fraudulent
  alt Trigger 1, holder challenge
    A->>HC: verified holder session, view consents, challenge link (not me)
    HC->>RL: reliance challenge
    RL->>PG: link SUSPENDED(CHALLENGED), notice to Bank B, trust-ops case opened
  else Trigger 2, issuer fraud finding
    BA->>PG: block REVOKED, credentials REVOKED(BLOCK_REVOKED)
    PG-->>RL: router notice UPSTREAM_CREDENTIAL_REVOKED(ISSUER_REVOKED)
    RL->>PG: link SUSPENDED(UPSTREAM_REVOKED) per Bank B policy
  else Trigger 3, provider incident
    GOV->>PG: evidence INVALIDATED (e.g. stand-in or model found spoofable)
    PG-->>RL: review task for links whose basis consumed that evidence
    RL->>PG: link SUSPENDED(INVESTIGATION)
  end
  BB->>PG: evidence review via basis (transfer receipts, holder verification evidence ids, consent, decision, policy versions)
  GOV->>PG: correlate platform audit chain (capture digests, challenge timing, share-code issuance)
  alt confirmed false
    BB->>RL: POST /reliance-links/{id}/revoke (FALSE_LINK_CONFIRMED)
    RL->>PG: link REVOKED, router map inactive, Bank B block SUSPENDED or REVOKED by Bank B own CDD
    GOV->>PG: lineage throttle, share-code channel review with Bank A
  else cleared
    BB->>RL: reinstate
    RL->>PG: link ACTIVE (only if upstream credential not REVOKED)
  end
  Note over PG: every step audited in Bank B and platform chains, Bank A chain has only its own actions
```

## 39. Failure and Recovery

Superset of the baseline table (BL §26). Test ids refer to [15 §42](15-testing-strategy.md#42-testing-strategy).

| # | Failure | Detection | Resulting state(s) | Recovery | Audit | Test |
|---|---|---|---|---|---|---|
| F1 | OVD source provider unavailable | Check ERRORED / TIMED_OUT | New attempts; at cap evidence `UNKNOWN(PROVIDER_UNAVAILABLE)` → `INSUFFICIENT_EVIDENCE` → `MANUAL_REVIEW` | Retry later via re-verification or reviewer | CHECK_ERRORED, DECISION_RECORDED | T-FR-01 |
| F2 | Invalid OVD source signature | `SourceDocumentVerifier` FAIL | Evidence FAIL → `DECISION_MADE` → `REJECTED` (`NOT_SCORED`) | None (hard failure) | VERIFICATION_HARD_GATE_FAILED | T-FR-02 |
| F3 | Initial liveness FAIL | Evidence FAIL | `REJECTED` | New session | VERIFICATION_HARD_GATE_FAILED | T-FR-03 |
| F4 | Initial liveness UNKNOWN (low quality) | Evidence UNKNOWN | Retry up to cap → `REJECTED` per policy (`LOW_QUALITY`) | Customer retries capture | CHECK_COMPLETED | T-FR-04 |
| F5 | Duplicate block (lookup index) | `DUPLICATE_CHECK` | `MANUAL_REVIEW` | Reviewer resolves | MANUAL_REVIEW_OPENED | T-FR-05 |
| F6 | Scoring engine error | ScoreResult ERRORED | `MANUAL_REVIEW` | Fix engine; rescore | SCORE_ERRORED | T-FR-06 |
| F7 | Manual review SLA passed | Sweeper | `EXPIRED` | New session | VERIFICATION_SESSION_EXPIRED | T-FR-07 |
| F8 | Signing agent unavailable | Worker call fails | Issuance `SIGNATURE_PENDING` (retry ≤ 24 h) → `FAILED`; **never ACTIVE unsigned** | Restore agent; re-request issuance | ISSUANCE_FAILED | T-FR-08 |
| F9 | Signing agent refuses (schema/context) | Agent error | Issuance `FAILED` | Fix assembler bug | ISSUANCE_FAILED + integrity alert | T-FR-09 |
| F10 | Trust signer unavailable (receipt) | Worker call fails | `RECEIPT_PENDING` retry → `FAILED` with orphan signature digest | Restore; reconciliation marks orphan | ISSUANCE_FAILED | T-FR-10 |
| F11 | Worker crash mid-check | Lease expiry | Check `TIMED_OUT` → new attempt | Automatic | CHECK_TIMED_OUT | T-FR-11 |
| F12 | Late provider result after timeout or cancel | Result for terminal check | Discarded | — | LATE_RESULT_DISCARDED | T-FR-12 |
| F13 | Concurrent transitions on one aggregate | `UPDATE … WHERE version` 0 rows | `CONFLICT` (retryable); one wins | Client/worker retries with fresh read | — | T-SM-05 |
| F14 | Duplicate command / replayed Idempotency-Key | Unique constraint | Original result returned | — | — | T-SM-06 |
| F15 | Bank A signature invalid at transfer | Verifier INVALID | `CREDENTIAL_SIGNATURE_INVALID` | None | TRANSFER_REJECTED | T-TR-04 |
| F16 | Trust snapshot stale or checkpoint missing | Verifier UNKNOWN | Retries → `INCONCLUSIVE` | Restore trust signer; holder retries later | TRANSFER_INCONCLUSIVE | T-TR-10 |
| F17 | Registry rollback / fork | Consistency check | Authenticity INVALID (`TRUST_SNAPSHOT_ROLLBACK`); page governance | Incident; root procedures | integrity alert | T-SIG-09 |
| F18 | Credential expired | Validity check | `CREDENTIAL_EXPIRED` | Holder refreshes with issuer | TRANSFER_REJECTED | T-TR-05 |
| F19 | Credential revoked (before or during transfer) | Status list / re-check | `CREDENTIAL_REVOKED` | None | TRANSFER_REJECTED | T-TR-06 |
| F20 | Status list stale | Freshness bound | Retries → `INCONCLUSIVE` | Publisher restored | TRANSFER_INCONCLUSIVE | T-TR-11 |
| F21 | Bank A key revoked (SUPERSEDED) | Registry | Past credentials still VALID; new issuance uses successor | — | KEY_REVOKED | T-SIG-05 |
| F22 | Bank A key compromised | Reconciliation / report | Window credentials SUSPECT → `CREDENTIAL_INVALID` at reliers; re-issue or revoke | Flow D | KEY_REVOKED, incident | T-SIG-06 |
| F23 | Transfer liveness FAIL | Evidence FAIL | `LIVENESS_FAILED` | New transfer | TRANSFER_LIVENESS_FAILED | T-TR-02 |
| F24 | Holder mismatch | Match FAIL | `HOLDER_MISMATCH`; lineage throttle | Flow E | TRANSFER_HOLDER_MISMATCH | T-TR-03 |
| F25 | Holder verification UNKNOWN / reference expired | Evidence UNKNOWN | Retry ≤ 3 → `INCONCLUSIVE` | Holder re-enrolls at issuer | TRANSFER_INCONCLUSIVE | T-TR-12 |
| F26 | Split capture (different frames for match) | `same_frames_as_liveness=false` | `HG-CAPTURE` FAIL → `LIVENESS_FAILED` | — | TRANSFER_LIVENESS_FAILED | T-TR-13 |
| F27 | Challenge replay / expired challenge | Token state | Upload rejected (409 / 422); transfer stays pending until TTL | Holder requests new challenge within cap | TOKEN_* | T-TR-14 |
| F28 | Consent denied | Holder action | `CONSENT_DENIED` | — | CONSENT_DENIED | T-TR-01 |
| F29 | Consent revoked before authorization | Holder action / re-check | `CONSENT_REVOKED` | — | CONSENT_REVOKED | T-TR-15 |
| F30 | Consent withdrawn after authorization, before retrieval | Release re-check | Delivery `REVOKED`, transfer `AUTHORIZATION_REVOKED` | — | DELIVERY_REVOKED | T-TR-16 |
| F31 | RP policy rejects | Pre-disclosure decision | `POLICY_REJECTED` | — | TRANSFER_POLICY_REJECTED | T-TR-07 |
| F32 | Presentation receipt signer unavailable | Worker | Stays `PRE_DISCLOSURE_ACCEPTED`, retry; TTL → `EXPIRED` | Restore | — | T-TR-17 |
| F33 | RP never retrieves | Authorization TTL | `DELIVERY_EXPIRED` | New transfer | TRANSFER_DELIVERY_EXPIRED | T-TR-18 |
| F34 | Transfer delivery retrieval by wrong institution | Audience check | 404; delivery unchanged | — | AUTHZ_DENIED | T-AZ-04 |
| F35 | Replay of delivered credential to Bank C | Presentation receipt audience | Rejected by Bank C intake (`REUSE_INTAKE_FAILED`) | — | VERIFICATION_HARD_GATE_FAILED | T-TR-19 |
| F36 | Graph edge revoked | Link state | Router stops notices; relier's own processes treat as not reliable | — | RELIANCE_LINK_REVOKED | T-GR-02 |
| F37 | Valkey unavailable | Client errors | Rate-limited flows fail closed (503); others continue | Restore | — | T-CA-03 |
| F38 | PostgreSQL unavailable | Health check | API 503; no state changes; outbox resumes after recovery | Restore | `/healthz` 503 | Phase 0 test |
| F39 | Raw material purge blob deletion fails | Worker | Stays `PURGE_PENDING`, retry, alert after 24 h | Ops | RAW_MATERIAL_PURGE_SCHEDULED | T-EN-08 |
| F40 | Provider response signature invalid | Adapter | Evidence `UNKNOWN(RESPONSE_SIGNATURE_INVALID)` + integrity alert | Investigate provider | integrity alert | T-LV-06 |
