# uKYC Phase 1 — Threat Model and Privacy Model

> **Status:** Accepted 2026-09-16 — implementation baseline. See [README](README.md). This is a design-time threat model. The roadmap requires the
> Phase 2 "threat model v1" to map threats to controls that exist *in code*; this document supplies the
> control design those mappings will cite.

## 40. Threat Model

### 40.1 Scope and Assumptions

- **System:** the single Phase 1 deployment ([01 §5.2](01-overview-scope-principles.md#52-deployment-topology-in-phase-1)) with simulated institutions, stand-ins, and optionally the liveness engine.
- **Adversaries:** external attacker; impostor presenter; malicious relying institution; malicious issuing institution; platform insider (operator, DBA); compromised provider; compromised dependency.
- **Trust assumptions:** as stated in [01 §5.3](01-overview-scope-principles.md#53-trust-statement). Properties that depend on trusting the operator are marked in the residual column.
- **Severity:** CRITICAL / HIGH / MEDIUM / LOW, assessed as impact × likelihood for a real deployment of the Phase 1 design. Phase 1 itself is not used with real customers.

### 40.2 Threat Register

| ID | Sev. | Threat | Attack | Control (Phase 1 design) | Detection | Response | Audit evidence | Residual / hardening |
|---|---|---|---|---|---|---|---|---|
| TH-01 | HIGH | **Fake identity** | Fabricated or edited document images | Identity claims require source-signed documents (`HG-DOC-SIG`); uploads only reach `AL1` via `INSTITUTION_OSV`; integrity and expiry gates | Signature-failure rate per channel | Reject; flag channel | `VERIFICATION_HARD_GATE_FAILED` + reason | Document AI tamper signals (Phase 3) |
| TH-02 | HIGH | **Stolen identity** | Impostor uses a real person's documents | Initial liveness + live-to-OVD-photo 1:1 match + UIDAI-like biometric auth, same capture | Match failure trends | Reject; manual review | Evidence records, decision reasons | Validated models (Phase 3) |
| TH-03 | HIGH | **Synthetic identity** | Real + fabricated attributes | Signed sources for identity claims; institution-scoped duplicate check; sanctions screening contract | Duplicate hits, OSV anomalies | Manual review | `DUPLICATE_CHECK` evidence | Cross-institution synthetic detection needs privacy-preserving matching (Phase 5) |
| TH-04 | CRITICAL | **Spoofed liveness** | Print, screen replay, mask | Challenge-bound capture; PAD signals; `HG-PROV` blocks `STAND_IN` / `UNVALIDATED_MODEL` outside dev | Liveness FAIL rates; challenge-not-observed rate | Reject; throttle | `LIVENESS` evidence with provenance | **No validated PAD in Phase 1** → no real use; Phase 3 |
| TH-05 | CRITICAL | **Deepfake / injection attack** | Virtual camera, emulator, real-time face swap injected into capture | Server nonce + on-screen visual code + active sequence + response timing; duplicate capture digest rejection; single-use challenge | Capture-integrity failures; timing anomalies | Reject; lineage throttle | `capture_challenges`, evidence `input_digest` | Injection detection and device attestation not in Phase 1 (Phase 3–4); **blocks real use** |
| TH-06 | CRITICAL | **Wrong holder presentation** | Valid credential presented by another live person | Single-capture 1:1 holder match against the issuer reference; `HG-HOLDER` | `HOLDER_MISMATCH` counts | Terminal mismatch; throttle; issuer-channel notice | Liveness + match evidence with shared `capture_id` | Model quality (Phase 3); device key (Phase 2) |
| TH-07 | CRITICAL | **Split capture** | Live person B for liveness, photo of A for match | One capture yields both evidence records; `same_frames_as_liveness`, `single_face_throughout`, `face_track_id` required | `HG-CAPTURE` failures | Reject | Evidence assertions | Engine must implement tracking (E7) |
| TH-08 | HIGH | **Stolen credential bytes** | Exfiltrated PortableCredential reused | Credential alone grants nothing: presentation needs share code, holder verification, consent, receipt audience | Intake failures without receipt | Reject | `REUSE_INTAKE_FAILED` | — |
| TH-09 | HIGH | **Stolen or phished share code** | Attacker obtains a one-time share code | 10 min TTL, single use, holder verification required, lineage throttle | Failures after redemption | Lock lineage; notify holder via issuer | `TOKEN_REDEEMED`, `TRANSFER_HOLDER_MISMATCH` | Holder wallet (Phase 2+) |
| TH-10 | CRITICAL | **Forged credential** | Modify or fabricate Bank A credential | Ed25519 over domain-separated strict JCS; registry key resolution; receipt required | Verifier INVALID rates | Reject | `SIGNATURE_VERIFICATION_COMPLETED` | — |
| TH-11 | HIGH | **Credential / transfer replay** | Re-submit a transfer proof or authorization | Unique `rp_nonce` per RP; single-use challenge, consent, authorization; Idempotency-Key; presentation receipt | Constraint violations | Reject | `ALREADY_CONSUMED` audit | — |
| TH-12 | HIGH | **Replay to another relying party** | Bank B (or thief) forwards delivery to Bank C | Presentation receipt `audience_institution_id`; intake gate rejects bare credentials | Intake failures | Reject | `VERIFICATION_HARD_GATE_FAILED` | Platform-signed receipt → holder device key (Phase 2) |
| TH-13 | HIGH | **Signing key compromise** | Attacker steals Bank A key | Agent custody; signing-log reconciliation; receipts; `compromised_since_log_seq`; SUSPECT window | Reconciliation mismatch; monitor alerts | Flow D | `KEY_REVOKED`, incident record | HSM/OpenBao (Phase 2) |
| TH-14 | HIGH | **Signing-oracle abuse** | Compromised core requests arbitrary signatures | Agent context/schema restriction, job authorization, rate limit, signing log; receipts only for validly signed credentials | Reconciliation vs issuer's own issuance records | Revoke key; incident | Agent signing log | Institution-held approval (Phase 2) |
| TH-15 | HIGH | **Rogue key registration** | Operator registers a key under Bank A | Institution-admin co-signature; governance approval entry; monitor alert for self-id registrations; checkpoints | `KEY_REGISTRATION_UNDER_YOUR_ID` notice | Revoke; incident | Registry entries | Bootstrap trust in governance; quorum (Phase 5) |
| TH-16 | HIGH | **Trust root / registry-ops compromise** | Forge entries or checkpoints | Offline root; short-lived root-certified ops keys; tenant-acknowledged checkpoints; rollback detection | Consistency failures | Root runbook ([06 §21.7](06-signatures-trust-registry-keys.md#217-platform-key-and-root-compromise)) | Checkpoints | External anchoring (Phase 5) |
| TH-17 | HIGH | **Encryption key compromise** | KEK or keyring files stolen | Per-institution/per-purpose KEKs; keys outside DB; rewrap; unwrap audit | Unwrap anomalies; host alerts | Emergency rotation; exposure assessment | `DEK_UNWRAPPED`, `KEK_ROTATED` | OpenBao (Phase 2), KMS/HSM (Phase 6) |
| TH-18 | HIGH | **Malicious relying institution** | Fake consent, over-collection, enumeration, probing | No RP consent API; scope = consent claims; coarse projection; uniform 404; rate limits; attempt caps | Authz denial spikes; attempt caps hit | Suspend RP institution | `AUTHZ_DENIED`, transfer audit | Post-delivery misuse is contractual/legal |
| TH-19 | HIGH | **Malicious issuing institution** | Issues false credentials; surveils reliers; mass revokes | Relier accepted-issuer policy; issuer blind to reliers; anonymous status-list fetch; governance suspension | Relier fraud reports; revocation spikes | Suspend or revoke issuer | Registry entries | Consortium governance (Phase 5) |
| TH-20 | HIGH | **Platform insider abuse** | Operator reads data, runs matcher, alters DB | Envelope encryption; purpose-of-use unwrap audit; append-only roles; hash chains with acknowledged checkpoints; separate agent secrets | Checkpoint mismatches; unwrap audits | Incident; key rotation | Audit chains | **Operator trusted for confidentiality and liveness in Phase 1** ([01 §5.3](01-overview-scope-principles.md#53-trust-statement)) |
| TH-21 | MEDIUM | **Institution reviewer browsing** | Reviewer reads claims without need | `CDD_REVIEW` purpose + role; rate limit; audit | Read-volume alerts | Access review | `DEK_UNWRAPPED(CDD_REVIEW)` | — |
| TH-22 | CRITICAL | **Global graph enumeration** | Discover all institutions of a person | No person node, no relationship endpoints, no cross-tenant queries; forbidden-endpoint CI check | Route 404s; scanner alerts | Block principal | `AUTHZ_DENIED` | Operator access |
| TH-23 | HIGH | **Graph correlation** | Link identities across institutions via ids or metadata | Institution-scoped subject refs; institution-keyed indexes; opaque lineage refs; no block ids in credentials | — | — | — | Credential linkability accepted ([04 §14.8](04-credential-and-presentation.md#148-linkability-accepted-phase-1-risk)); Phase 5 unlinkability |
| TH-24 | HIGH | **Unauthorised traversal** | Follow edges beyond own | No traversal capability; G1–G5 only | — | — | — | — |
| TH-25 | CRITICAL | **False identity link / link poisoning** | Create reliance on a wrong person | Link only from evidence chain A–G; holder challenge; issuer notices; evidence invalidation | Challenges, notices | Flow F | Link basis + events | Validated liveness (Phase 3) |
| TH-26 | MEDIUM | **Stale relationship** | Rely on outdated link | `reliance_valid_until`; sweeper; notices | Sweeper metrics | Expire | `RELIANCE_LINK_EXPIRED` | Sweeper interval |
| TH-27 | MEDIUM | **Revoked relationship use** | Use data via revoked link | Links grant no data access; new data needs a new consented transfer | — | — | — | — |
| TH-28 | HIGH | **Consent replay** | Reuse granted consent | Single-use `CONSUMED`; bound to transfer and challenge digest | Constraint violations | Reject | `ALREADY_CONSUMED` | — |
| TH-29 | CRITICAL | **Forged consent** | RP or insider records consent | Platform-rendered text; `GRANTED` only with holder verification in same transaction | Grant without verification impossible (guard) | — | Consent + holder evidence linkage | WebAuthn-signed consent (Phase 2); operator trusted in Phase 1 |
| TH-30 | HIGH | **Authorization escalation / BOLA** | Access other tenants' objects; escalate roles; request extra claims | Deny-by-default authz table; tenant-scoped queries; `disclosed_claims` fixed from consent; role checks | Denials; cross-tenant test suite | Block; fix | `AUTHZ_DENIED` | RLS (Phase 2) |
| TH-31 | HIGH | **Database compromise (read)** | Dump PostgreSQL | No plaintext PII or biometrics; keys outside DB; HMAC indexes; wrapped DEKs useless without KEKs | DB access logs (Phase 2 `pgaudit`) | Rotate; assess | — | Combined DB + keyring host compromise exposes data (Phase 2 OpenBao) |
| TH-32 | HIGH | **Database tampering (write)** | Alter states, audit, registry | Append-only triggers + roles; hash chains; signed artefacts verify independently; acknowledged checkpoints | Chain verification | Incident; restore | Checkpoint mismatch | Owner-level bypass detectable only after export |
| TH-33 | MEDIUM | **Cache authority confusion** | Poison or stale Valkey used as truth | PostgreSQL authority for status, consent, nonce, idempotency, key status; immutable-content caching only | Cache-poisoning tests | — | — | — |
| TH-34 | HIGH | **Biometric oracle probing** | Use the matcher to test whether media resembles a subject | Match only after liveness PASS; result class only; no distances outside core; attempt caps; throttle | Attempt caps | Lock lineage | Evidence counts | — |
| TH-35 | MEDIUM | **Status oracle** | RP learns revocation or suspension via transfer errors | Coarse projection before holder verification; status list fetched whole | — | — | — | Timing side channels |
| TH-36 | MEDIUM | **Clock manipulation / skew** | Backdated signatures; expiry games | Log-sequence ordering; DB `now()`; ±60 s tolerance; server-side TTLs | Receipt/signing-log reconciliation | — | — | — |
| TH-37 | HIGH | **Canonicalisation / parser differential** | Duplicate keys, number formats, Unicode forms | Strict JSON profile; re-canonicalise and byte-compare; NFC at assembly only | Verifier `CRED_NON_CANONICAL` | Reject | Verification evidence | — |
| TH-38 | MEDIUM | **Algorithm substitution / downgrade** | Change `alg` in artefact | `alg` taken from registry; allowlist; header inside signed bytes | `ALG_MISMATCH` | Reject | — | — |
| TH-39 | MEDIUM | **Ciphertext swapping** | Move ciphertext between rows or tenants | Data AAD binds tenant, institution, object, field, schema, DEK | Decryption failures | Integrity alert | `DECRYPTION_FAILED` | — |
| TH-40 | HIGH | **Compromised or malicious provider** | Provider returns PASS-like signals for spoofs | Signed responses; provenance and weights digest; `provider_class` gating; evidence invalidation | Signal distribution drift (Phase 3 monitoring) | Invalidate evidence; review links | `EVIDENCE_INVALIDATED` | Model registry (Phase 3) |
| TH-41 | MEDIUM | **Denial of service** | Upload floods; GPU-expensive captures; code brute force | Upload size and duration limits; rate limits (fail closed where security-relevant); attempt caps | 429/503 rates | Block sources | — | Load testing (Phase 6) |
| TH-42 | HIGH | **PII leakage via logs, metrics, errors** | Sensitive values in logs or exception text | Allowlist logging in `crypto`, `providers`, `holderchannel`, `domain/credential`; slog denylist expanded; structured errors; no score histograms on public metrics | Log scanning in CI tests | Fix; rotate if keys | — | OpenTelemetry scrubbing (Phase 2) |
| TH-43 | MEDIUM | **Holder page phishing / clickjacking** | Clone or frame the consent page | CSP `frame-ancestors 'none'`; platform origin; codes useless elsewhere | Referrer anomalies | Takedown | — | Holder device binding (Phase 2) |
| TH-44 | MEDIUM | **Holder session hijacking** | Steal holder cookie | `HttpOnly`/`Secure`/`SameSite=Strict`; bound to one transfer; 30 min TTL; re-verification for withdrawal | Session anomalies | Revoke session | `TOKEN_REVOKED` | — |
| TH-45 | HIGH | **Model supply chain / licence** | Malicious or unlicensed weights | `weights_digest` on evidence; provenance; licence recorded; non-commercial InsightFace weights flagged as blocker | Digest mismatch | Refuse model | Evidence provenance | Model registry + approval (Phase 3); dependency scanning (Phase 2) |

### 40.3 Security Property Map (updated)

| Mechanism | Property | Does **not** provide |
|---|---|---|
| Bank A Ed25519 signature (agent-held key) | Issuer authenticity, artefact integrity | Presence, validity, consent |
| Trust registry + checkpoints + co-signatures | Correct issuer public-key resolution; tamper evidence | Protection from a malicious governance bootstrap |
| Issuance receipt (trust log) | Independent ordering of issuance vs key events | Claim truth |
| Signed status list | Issuer-attested status, anonymous fetch | Instant propagation (bounded by freshness) |
| AES-256-GCM envelope (split AAD) | Confidentiality, authenticated ciphertext, context binding | Authenticity of the issuer; protection from the key holder |
| Consent (platform-rendered, bound to holder verification) | Scoped, single-use authorization by the holder | Protection from the operator (Phase 1) |
| Challenge-bound single capture | Freshness; one presenter for both assertions | Injection-attack detection (Phase 3–4) |
| Fresh liveness evidence | Live presenter now | Identity of presenter |
| 1:1 holder match evidence | Presenter ↔ credential subject | Liveness |
| Presentation receipt | Audience and nonce binding | Holder non-repudiation (Phase 2) |
| Policy engine | Institution- and purpose-specific decision | Evidence quality |
| Audit chains + acknowledged checkpoints | Evidence of actions; tamper evidence | Prevention of insider actions |
| Reliance graph controls | No unauthorised discovery; issuer blind to reliers | Unlinkability of credentials |

### 40.4 Walk-through against the implemented controls (Sprint 1.9)

Gate 1B asks for every threat row to be marked implemented, partial or deferred, with the phase that
finishes it. This is that walk: each row read against the code that is supposed to answer it, with
the file or test that justifies the mark. **No row is marked implemented on the strength of a design
paragraph.** Where a control exists but rests on a stand-in provider, it is `PARTIAL`, because a
control whose evidence is labelled `STAND_IN` is a control in form only.

Three marks are used:

- **IMPLEMENTED** — the control is built, and a test fails if it is removed.
- **PARTIAL** — part of the control is built and part is not, or it is built on a stand-in. The note
  says which part, and the phase that finishes it.
- **DEFERRED** — not built in Phase 1B, by an explicit decision, with the phase named.

| TH | Mark | Evidence | What is, or is not, there |
|---|---|---|---|
| TH-01 Fake identity | PARTIAL | `HG-DOC-SIG` in `domain/gates`; `ovd.SourceDocumentVerifier`; T-FR-02 | Source-signed documents, integrity and expiry gates are built and a failure is terminal. The customer-upload path (`INSTITUTION_OSV`) is in the code as a provenance class but its review flow moved to **Phase 4** by product-owner decision, so uploads cannot reach `AL1` today |
| TH-02 Stolen identity | PARTIAL | `domain/verification` liveness and identity-match checks; `providers/standin` | Both checks run on one capture at initial KYC, with provenance recorded. Every finding is `STAND_IN`: the control's *shape* is proven, its strength is not. Validated models **Phase 3**; the adapter **P1.12, deferred to the end of the roadmap** |
| TH-03 Synthetic identity | PARTIAL | `onboarding.DuplicateProvider`; `DUPLICATE_CHECK` evidence; T-FR-05 | Institution-scoped duplicate detection with an atomic reservation is built, and sanctions screening exists as a contract with a stand-in. Cross-institution synthetic detection needs privacy-preserving matching — **Phase 5** |
| TH-04 Spoofed liveness | PARTIAL | `HG-PROV`; `lintcheck/standin_exclusion_test.go`; `transfer/verify.go` | The challenge binding is built and `HG-PROV` refuses a `STAND_IN` or `UNVALIDATED_MODEL` finding outside dev — which is what makes the deferral safe rather than silent. There is **no validated PAD**, so the system cannot be used against real spoofing. **Phase 3** |
| TH-05 Deepfake / injection | PARTIAL | `capture_challenges`; server nonce, visual code and duration in `transfer/verify.go`; T-TR-13, T-TR-14 | Server nonce, on-screen code, single-use challenge, duplicate-digest rejection and response timing are built and tested. Injection detection and device attestation are not — **Phase 3–4**. This row, with TH-04, is why Phase 1B is not a production system |
| TH-06 Wrong holder presentation | IMPLEMENTED | **E2E-04**; T-TR-03; `ALineageThatKeepsFailingIsLocked` | A live impostor is terminal, gets no delivery and no reliance, leaves the credential untouched, and closes the lineage after five tries. Model quality is TH-02's problem, not this row's |
| TH-07 Split capture | IMPLEMENTED | **E2E-02** assertion C; `HG-CAPTURE`; T-TR-13 | The platform requires `challenge_observed` and `single_face_throughout` and fails closed without them, and the two findings must share a `capture_id` — asserted, and a mutant that gives each its own capture is killed. The *tracking* behind the assertion is the engine's (change E7) |
| TH-08 Stolen credential bytes | IMPLEMENTED | `transfer` request flow; **E2E-02** assertion B | Credential bytes alone grant nothing: a presentation needs a holder session, a consent and a passed capture |
| TH-09 Stolen or phished share code | IMPLEMENTED | `transfer/codes.go`; `ShareCodeRedemptionsAreThrottled`; **E2E-04** | TTL, single use, redemption throttle, and holder verification after redemption — which is exactly the E2E-04 case |
| TH-10 Forged credential | IMPLEMENTED | `internal/verifier`; T-TR-04; **E2E-02** assertion A | A credential whose signature does not verify, or whose receipt is missing, is refused — both proven by mutants that make the delivery carry them |
| TH-11 Credential / transfer replay | IMPLEMENTED | `rp_nonce` per request; `TokensAreSingleUseAndImmutable`; applier command dedupe (T-SM-06) | |
| TH-12 Replay to another relying party | IMPLEMENTED | presentation-receipt audience; T-TR-19 (`TheIntakeRefusesADeliveryThatIsNotItsOwn`) | |
| TH-13 Signing key compromise | IMPLEMENTED | **E2E-03**; `internal/reconcile`; T-SIG-06 | The window is enforced by `log_seq` in the verifier, in the reliance the platform suspends, and in the notice each relier gets — and a compromised key cannot vouch for its successor |
| TH-14 Signing-oracle abuse | IMPLEMENTED | agent context and schema restriction; institution-held approval (P2.9, OD-17); `TestTheAgentNeverSignsAnApproval`; `TestAnApprovalIsRefusedOutsideItsWindow`; `TestAnApprovalsBudgetIsFinite`; signing-log reconciliation | **Prevented, not only detected (Phase 2).** An institution agent signs only under an approval the institution issued with a key the platform never holds, inside its window and budget, and the signing log names the approval each signature was taken under. An agent configured without an approval key keeps the Phase 1 position and is recorded as the weaker one |
| TH-15 Rogue key registration | IMPLEMENTED | `trust.Governance.RegisterKey`: PoP + admin co-signature + nonce + continuity | **E2E-03** also shows the refusal when continuity cannot be given |
| TH-16 Trust root / registry-ops compromise | PARTIAL | offline `trust_root`, root-certified `registry_ops`, signed checkpoints, windows by `log_seq`; rotation delay set and recorded in the entry (P2.9) — `TestTheDelayIsTheOneTheKeyWasRegisteredUnder` | The rotation delay is now enforced and replayable: it travels with the registration, so a platform cannot lower it afterwards to justify an early activation. Multi-party quorum and external anchoring remain **Phase 5** |
| TH-17 Encryption key compromise | IMPLEMENTED | OpenBao Transit custody (P2.1) — `TestTransitWrapsAndUnwrapsWithoutHoldingTheKey`; epoch KEKs (P2.9, R-18) — `TestRetiringAnEpochShredsWhatWasNotCarriedForward`; purpose-of-use audit | The KEK is never read by the gateway, and `ENV=prod` requires OpenBao. Each KEK version is an epoch: live data keys are rewrapped forward and a drained version is destroyed once the backup window has passed, so a destroyed data key is unrecoverable from backups and WAL too. KMS/HSM custody is **Phase 6** hardening, not a gap in this control |
| TH-18 Malicious relying institution | IMPLEMENTED | no RP consent API; `authz` deny-by-default; BOLA suite; coarse projection; **E2E-04** | A relier cannot assert a consent, read another tenant's object, or use a transfer as a status oracle |
| TH-19 Malicious issuing institution | PARTIAL | relier `relying` policy (accepted issuers per purpose); notices; **E2E-02** assertion F; abusive-revocation detection (P2.9) — `TestAnIssuerIsJudgedAgainstItself` | A relier chooses whose credentials it accepts and the issuer cannot see who relied. A revocation spike is now *detected*, each issuer judged against its own history; acting on it — suspending the issuer — is a governance decision, deliberately not automatic, and consortium governance is **Phase 5** |
| TH-20 Platform insider abuse | PARTIAL **by design** | envelope encryption; OpenBao custody (P2.1); `custody` unwrap audit; audit chains with signed checkpoints; holder device keys (P2.4) — `TestTheReceiptCarriesWhatTheHoldersDeviceApproved`; institution-held signing approval (P2.9) | The platform can no longer read a KEK, sign an unapproved credential, or present for a holder who registered a device key. It is still trusted for confidentiality of what it is authorized to unwrap and for liveness: every unwrap is audited, which makes abuse *detectable*, not impossible. Distributing that trust is **Phase 5** |
| TH-21 Institution reviewer browsing | PARTIAL | `CDD_REVIEW` purpose in `keyprovider/purpose.go`; `authz` reviewer role; unwrap audit; per-reviewer read quota (P2.9) — `TestAReviewerOverTheirQuotaIsRefused`; `TestAQuotaCountsCustomersNotReads` | A reviewer's read is purpose-bound, role-gated, audited and capped at a number of distinct customers per window, counted from the audit chain and enforced in the key provider. What a ceiling cannot see — a reviewer reading unusual files in usual numbers — needs anomaly detection, which no phase yet owns; proposed for **Phase 6**'s full threat-model pass rather than assumed |
| TH-22 Global graph enumeration | IMPLEMENTED | `lintcheck/forbidden_endpoints_test.go`; **E2E-02** assertion F | There is no person node, no relationship route and nothing in the issuer's tenant to enumerate — asserted as data, not only as a missing endpoint |
| TH-23 Graph correlation | IMPLEMENTED | institution-scoped lookup index (`digest.PurposeIndex`); opaque `issuer_lineage_ref` | An index is not comparable across institutions, and the lineage reference is a keyed digest with its preimage pinned |
| TH-24 Unauthorised traversal | IMPLEMENTED | `reliance/read.go` G1–G5 only; `WhoCanSeeALink` | No traversal capability exists to abuse |
| TH-25 False identity link / poisoning | IMPLEMENTED | `reliance_link_basis` with invariant I11; **E2E-05** | A link needs a DELIVERED transfer addressed to this institution and its own VERIFIED reuse session; the basis names every piece of evidence, which is what makes the investigation in E2E-05 possible |
| TH-26 Stale relationship | IMPLEMENTED | `reliance_valid_until`; `links.ExpireDue`; `TheSweepsExpireAndCloseLinks` | |
| TH-27 Revoked relationship use | IMPLEMENTED | links grant no data access; **E2E-07** | A reliance is a record, not a key: new data needs a new consented presentation, which E2E-07 shows is not forthcoming after withdrawal |
| TH-28 Consent replay | IMPLEMENTED | consent `CONSUMED` by its authorization; **E2E-02** assertion B | Asserted as "consumed exactly once, by the authorization that released the claims" |
| TH-29 Forged consent | IMPLEMENTED | platform-rendered text re-checked against the artefact digest; `AConsentIsOnlyTheTextThatWasShown` | `GRANTED` only with a verified holder, asserted in **E2E-02** B by comparing the grant against the holder-match finding |
| TH-30 Authorization escalation / BOLA | IMPLEMENTED | `internal/authz` deny-by-default table; BOLA suite generated from the route table | |
| TH-31 Database compromise (read) | IMPLEMENTED | `schemacheck/pii_columns_test.go`; envelope encryption; HMAC indexes; PII lint | No plaintext PII column exists, and the test fails if one is added without review |
| TH-32 Database tampering (write) | IMPLEMENTED | append-only triggers and the four-role split; per-tenant audit hash chain; `ChainFromTheDatabaseDetectsTampering` | Every E2E test in this sprint re-verifies both banks' and the platform's chains at the end |
| TH-33 Cache authority confusion | IMPLEMENTED | PostgreSQL authority for status, consent and nonces; T-CA-03 (Valkey down fails rate-limited flows closed and nothing else) | |
| TH-34 Biometric oracle probing | IMPLEMENTED | match only after liveness PASS; attempt caps; `TheIssuerSeesItsReferenceOpenedAndNotWhoAsked` | A relier cannot run the matcher: it gets PASS/FAIL/UNKNOWN and never a distance |
| TH-35 Status oracle | IMPLEMENTED | `relierStatus` §15.6 table; `TheRelierSeesNoStatusBeforeVerification`; T-KC-12 | **E2E-04** asserts a failed presentation reads identically to an abandoned one |
| TH-36 Clock manipulation / skew | IMPLEMENTED | ordering by `log_seq` and sequence numbers, never timestamps; database `now()`; ±60 s tolerance | **E2E-03** measures the compromise window in log positions; **T-TR-05** shows the ±60 s tolerance is real |
| TH-37 Canonicalisation / parser differential | IMPLEMENTED | `crypto/canonjson` strict profile with the RFC 8785 vectors; strict decoder rejecting duplicate keys and floats | |
| TH-38 Algorithm substitution / downgrade | IMPLEMENTED | `alg` taken from the registry, not the artefact; purpose table | |
| TH-39 Ciphertext swapping | IMPLEMENTED | split AAD binding tenant, institution, object type and id, field, schema version and `dek_id`; `crypto/envelope/aad.go` | |
| TH-40 Compromised or malicious provider | IMPLEMENTED | signed provider responses; `ResponseSignatureStatus`; T-LV-06 | An unverifiable response is `UNKNOWN(RESPONSE_SIGNATURE_INVALID)`, never a finding |
| TH-41 Denial of service | PARTIAL | upload size and duration limits; code-redemption and per-tenant rate limits in `internal/ratelimit`; lineage throttle | The limits that protect correctness are built. Capacity-level protection is unmeasured — **Phase 6** (R-19) |
| TH-42 PII leakage via logs, metrics, errors | IMPLEMENTED | `internal/logging` allowlist boundary; PII lint and captured-log scan in `verify.sh` and CI; `TestTheGatewayLogsNothingPersonal` | |
| TH-43 Holder page phishing / clickjacking | IMPLEMENTED | `Content-Security-Policy` with `frame-ancestors 'none'` on the holder origin; platform-rendered page | |
| TH-44 Holder session hijacking | IMPLEMENTED | `HttpOnly`, `Secure`, `SameSite=Strict`, bound to one transfer, `X-UKYC-Holder-CSRF` on every holder change | |
| TH-45 Model supply chain / licence | PARTIAL | `weights_digest` and `model_version` on every evidence record | The provenance fields are carried and asserted. **G-02 stands: the InsightFace weights are non-commercial, which is a deployment blocker**, and no model is validated — **Phase 3**, with P1.12 at the end of the roadmap |

**Totals: 31 implemented, 14 partial, 0 silently deferred.** Every partial row names the phase that
finishes it and the thing that is missing. Two rows — TH-04 and TH-05 — are the reason this phase's
output is not a production system, and they were always going to be: liveness is a Phase 3 problem
with a Phase 1 contract around it.

**The two rows the walk-through changed.** TH-01 and TH-19 were written as implemented in the design
and are partial as built: the customer-upload review path went to Phase 4 by decision, and nothing
detects an issuer revoking at abusive scale. Both are now marked and noted rather than left to read
as done.


## 41. Privacy Model

### 41.1 Principles

1. **Minimise:** collect only what the institution's CDD needs; never keep what the core does not use.
2. **Scope identity to institutions:** no global identifier; no cross-institution matching in Phase 1.
3. **Asymmetric visibility:** the issuer does not learn who relied; reliers learn only what the holder consented to.
4. **Purpose-bound processing:** every decryption names a purpose of use and is audited.
5. **Special handling of biometrics and national identifiers.**
6. **Bounded retention** keyed to institution lifecycles, not indefinite.
7. **Holder transparency:** the holder can see consents and resulting links, withdraw, and challenge.

### 41.2 Data Classification

| Class | Examples | Storage | Encryption | May appear in logs / events / audit | Retention |
|---|---|---|---|---|---|
| **P0 Public trust data** | Registry entries, public keys, status lists, checkpoints | PostgreSQL | No (signed) | Yes | Indefinite (verification history) |
| **P1 Pseudonymous operational** | Internal ids, states, reason codes, versions, digests of high-entropy artefacts | PostgreSQL | No | Yes | With parent aggregate |
| **P2 Personal data** | Names, DOB, address, masked document numbers, delivered claims | PostgreSQL envelopes (C2, C3, C5, C6) | AES-256-GCM, per-institution `pii` KEK | **No** | Institution retention (legal review) |
| **P3 Sensitive personal data** | Face templates (C4), captures (C7), document images (C1), document photos | Envelopes / blob store | AES-256-GCM, `biometric` / `document` KEKs | **No** | C4: max age / consent; C7: ≤ 15 min; C1: retention |
| **P4 Secrets** | Signing keys, KEKs, HMAC keys, API key plaintext, holder tokens | Agent / keyring mounts; hashes only in DB | Outside DB | **Never** | Rotation schedule |

### 41.3 Minimisation Decisions

| Decision | Rationale |
|---|---|
| No global customer id; `subject_reference` random and institution-scoped | Prevent correlation |
| No block ids or subject references in PortableCredential | Prevent cross-RP correlation |
| PortableCredential carries commitments, not values | Disclosure only under consent |
| No raw documents delivered in Phase 1 | Minimise transfer |
| No score, tier or decision in the portable credential | No global score; less inference |
| Engine holds no templates, no gallery, no PII | Remove the biometric search engine |
| Similarity and liveness values never leave the core | Prevent oracle and profiling |
| Captures destroyed after evaluation | Minimise biometric retention |
| Audit and events carry HMACs and ids only | PII-free audit |
| UIDAI-like auth only at initial KYC | Relying parties do not collect national identifiers |
| Status lists fetched whole | Issuer cannot learn who checks |

### 41.4 Disclosure and Visibility

- "Who knows what": [08 §24.4](08-consent-authorization-revocation.md#244-disclosure-matrix-who-knows-what).
- Graph visibility: [02 §8.3](02-identity-blocks-and-reliance-graph.md#83-visibility-matrix).
- Relying-party projection: [04 §15.6](04-credential-and-presentation.md#156-relying-party-projection-no-status-oracle).
- Audit views per tenant: [11 §32.3](11-events-audit-data-model-cache.md#323-chains-and-views).

### 41.5 Linkability Analysis

| Correlator | Who can link | Phase 1 status | Mitigation now | Future |
|---|---|---|---|---|
| `credential_id`, signature bytes, commitments | Colluding reliers that received the same credential | **Accepted risk** | Delivery only after consent; `presentation_id` in APIs | Batch issuance per RP or BBS+ (Phase 5 evaluation) |
| Status-list index | Colluding reliers | Accepted | Large lists, random indices | Per-RP credentials |
| Issuer share-code timing | Issuer, via its own share-code issuance timing vs unwrap audit | Accepted (low) | No RP identity in issuer chain | Holder wallet share codes (Phase 2+) |
| Delivered claim values | Reliers (by design) | By consent | Scope = consent | Selective disclosure proofs (evaluate Phase 5) |
| `issuer_lineage_ref` | Only the platform router | Mitigated | HMAC with platform routing key | Per-relier refs (Phase 5) |
| Institution-scoped `lookup_index` | Only within the institution | Mitigated | Institution keys | — |

### 41.6 Biometric Handling Rules

1. Templates are created only with explicit `BIOMETRIC_REUSE_ENROLLMENT` consent, only from a live capture, and **never** from Aadhaar-sourced images.
2. Templates are encrypted under the owning institution's `biometric` KEK and unwrapped only for `HOLDER_MATCH` (transfer guard) or re-enrollment.
3. 1:1 only. Never 1:N, never galleries, in the core or the engine.
4. Max age (default 365 days); destroyed on revocation, expiry or block revocation.
5. Captures are destroyed after evaluation; capture digests are stored only as HMACs.
6. No biometric values in logs, metrics, events, audit, API responses or notices.
7. Liveness runs before matching; matching on failed-liveness media is prohibited.

### 41.7 Retention Schedule (configurable defaults; requires legal review)

| Data | Default retention (Phase 1 config) | Trigger |
|---|---|---|
| Captures (C7) | ≤ 15 min | Evaluation complete |
| Raw documents (C1) | While block operational + `retention_period` after `CLOSED` / `REVOKED` | Block lifecycle |
| Block claims (C3), credential disclosures (C5) | Same as raw documents | Block `ARCHIVED → PURGED` |
| Holder biometric reference (C4) | ≤ max age; destroyed on revoke | Reference FSM |
| Delivered claims (C6) | Relier's own retention (relier block lifecycle) | Relier |
| Rejected-session raw material | Policy `retain_rejected` (legal review) | Session terminal |
| Audit records, events | Retention period for audit (legal review), then signed archive export | Partition age |
| Registry, receipts, status lists | Indefinite (verification history; no personal data) | — |

**As built (Sprint 1.9).** The privacy claims above were walked against the code with
[§40.4](#404-walk-through-against-the-implemented-controls-sprint-19). Three notes:

- **§41.6 holds in full.** A template is created only under `BIOMETRIC_REUSE_ENROLLMENT` consent
  (`domain/biometricref`), unwrapped only for `HOLDER_MATCH` and zeroed after the comparison, matched
  1:1 with no gallery or search anywhere in the core, aged out by `MaxAge` and destroyed on
  revocation, expiry or the block's revocation. Liveness runs first and a failed-liveness capture
  never reaches the matcher — asserted in **E2E-04**, where the match is only computed because
  liveness passed.
- **§41.7's schedule is configuration (Phase 2, P2.9).** Phase 1 built the mechanism — purge by key
  destruction, legal hold, the `PURGE_PENDING` retry (T-EN-08), the reliance `retention_until` date —
  and left the schedule implied. `retention_period_days`, `retain_rejected` and
  `rejected_retention_days` are now policy keys validated at load, with the defaults in
  `policy.DefaultRetention` (1826 days; rejected-session material not retained). A block's retention
  clock uses its institution's own period, and the scheduler settles rejected-session material — kept
  until a date or purged — and schedules the purge of kept material once its date passes. The
  periods themselves still **require legal review (Phase 6)**. Epoch KEKs (R-18) extend the purge to
  backups and WAL.
- **§41.5's accepted risks are still accepted, and still unmitigated.** A credential presented to two
  reliers is linkable by its bytes, and nothing in Phase 1B changes that. It is recorded here because
  an accepted risk that stops being restated stops being accepted and starts being forgotten.

### 41.8 Holder Transparency and Rights

| Capability | Phase 1 mechanism |
|---|---|
| See what is requested, by whom, for what purpose | Platform-rendered consent page |
| Decline | `CONSENT_DENIED` |
| See own consents and resulting links | Holder channel (`VERIFIED_HOLDER`) |
| Revoke before use / withdraw after use | Holder channel |
| Challenge a link | Holder channel → link `SUSPENDED(CHALLENGED)` |
| Revoke biometric reuse enrollment | Via issuing institution (API) → reference `REVOKED` → credentials revoked |
| Access, correction of institution-held data | Through each institution's own processes (outside uKYC core in Phase 1) |

### 41.9 Legal Review Flags (Phase 6; no compliance claims made)

| Topic | Design touchpoint |
|---|---|
| PMLA / KYC record-keeping periods | Raw material and block retention; relier retention after withdrawal |
| RBI KYC directions (OVD list, periodic updation, CKYC interplay) | Document types, `cdd_due_at`, CDD refresh sessions |
| DPDP Act (consent, purpose limitation, withdrawal, data principal rights) | Consent artefact, withdrawal semantics, holder rights |
| Aadhaar-related restrictions (numbers, biometrics, e-KYC photos) | `AADHAAR_DERIVED` handling; never a template source; UIDAI-like only at initial KYC |
| SEBI / KRA reuse rules | Purpose codes and relier policies |
| Biometric template reuse across institutions | `ISSUER_ENROLLED_FACE_1TO1` method |
| Model weights and dataset licences | Engine change E18; [05 §19.6](05-liveness-engine-integration.md#196-licensing-and-model-provenance) |
| Cross-institution notices and linkage records | Reliance links and router |
