# Reuse Architecture — As Built (Phase 2B, ADR-030)

> 2026-10-09. The reuse protocol as implemented on `feature/phase-2b-institution-custody`. Apex Bank verified
> a person first; Nova Finance reuses that verification. No holder or wallet application is involved.

**Principle.** The government proves the document is genuine. Apex proves it verified that exact document and
person. uKYC proves the identity relationship and what it released. Nova proves the person is present now and
verifies the whole chain itself. Each institution keeps its own data.

## 1. Initial KYC at Apex

```
Government ──signs──► document (canonical JSON: claims, photo_digest)       [CtxSourceDocument]
      │                         │ SHA-256 → document_digest
      ▼                         ▼
/ovd-sources (uKYC pulls) ──► verify gov signature (key from registry) ──► Apex store: document, claims
      │
checks → decision VERIFIED ──► block version (fingerprints, document digests, evidence ids) → version_digest
      │                                                                     (= anchor commitment)
      ▼                                                                     anchor linked by HMAC(subject)
issuance ──► credential v2 (claim/document/evidence commitments, anchor_commitment)   [CtxCredential]
      │       signed by Apex's credential_signing key in Apex's agent; registry CREDENTIAL_LOGGED + receipt
      ▼
attestation {issuer, verification_id, credential_id, credential_digest, document_digest,
             document_issuer_key_id, VERIFIED, assurance, policy, verified_at, env}     [CtxVerificationAttestation]
      │       signed by the same Apex key, checked against the registry before it is kept
      ▼
Apex store: credential, openings, attestation        uKYC: credential digest/status/receipt, attestation digest
```

## 2. Reuse at Nova — sequence

```
Nova app: consent; OTP at the government source → fresh control document; fresh short video → Nova capture
store; 32-byte nonce; one-time HPKE key pair
   │
   ▼ POST /api/v1/reuse-requests {purpose, claims, control_document, capture_ref, capture_digest, nonce,
   │                              recipient_key, consent_artefact}
uKYC  1 nonce unused by Nova ........................................ else REFUSED NONCE_REPLAYED
      2 government signature on the control document ............... else REFUSED SOURCE_DOCUMENT_UNVERIFIED
      3 liveness on Nova's capture; 1:1 face vs the document photo .. else REFUSED LIVENESS_FAILED /
                                                                       FACE_DOES_NOT_MATCH_DOCUMENT
        (before anything of Apex's moves)
      4 resolve anchor by HMAC(government subject) .................. else NO_ELIGIBLE_VERIFICATION
      5 select credential: ACTIVE, unexpired, INSTITUTION custody, attested, other issuer, relier policy,
        and the exact document it was issued on ..................... else NO_ELIGIBLE_VERIFICATION
      6 release authorization {request_id, credential_id, credential_digest, document_digest,
        anchor_commitment, claims, recipient_key, nonce, expires +2 min}            [CtxReleaseAuthorization]
   │
   ▼
Apex store: verify uKYC signature and expiry; nonce never seen; credential digest and document digest equal
what it holds; keep only authorized claim openings; HPKE-seal {document, attestation, credential, openings}
to the one-time key ............................................... else REFUSED ISSUER_STORE_UNAVAILABLE
   │
   ▼ ciphertext only
uKYC  7 reuse receipt {request, audience, issuer, purpose, credential_digest, attestation_digest,
        anchor_commitment, document_digest, control_document_digest, consent_digest, nonce_digest,
        capture_digest, liveness, face_match, provider_class, claims, authorization_expires_at}
                                                                                    [CtxReuseReceipt]
   │
   ▼ {package, binding, receipt}
Nova  verifier.VerifyReuse — §4 — then POST /api/v1/reuse-requests/{id}/acceptance {accepted, reason_codes}
uKYC  records ACCEPTED and Nova's pairwise relationship (anchor_relationships); returns rel_… only
```

## 3. Objects

| Object | Apex stores | uKYC stores | Nova stores | Signed by | Hashed / committed | Anchored later |
|---|---|---|---|---|---|---|
| Customer | ✔ | — | its own | — | — | — |
| Government document | ✔ | SHA-256 only | ✔ (Apex's, released) | government | document_digest | — |
| Government signature | ✔ | — | ✔ | government | — | — |
| Document digest | ✔ | ✔ | ✔ | — | in credential + attestation | possibly |
| Apex attestation | ✔ | digest | ✔ | Apex credential_signing key | attestation_digest in receipt | possibly |
| Credential | ✔ | digest, status, receipt | ✔ | Apex | credential_digest (registry) | ✔ |
| Credential openings | ✔ | — | authorized claims only | — | open commitments | — |
| Document commitment | in credential | in credential_documents | ✔ | Apex (in credential) | salted | via credential |
| Evidence commitment | in credential | in credential_evidence | ✔ | Apex (in credential) | salted | via credential |
| Identity block | — | ✔ (pairwise, no values) | — | — | version_digest | ✔ |
| Identity anchor | — | ✔ internal | — | — | HMAC resolution index | — |
| Anchor commitment | in credential | ✔ | ✔ | Apex (in credential), uKYC (in receipt) | version_digest | ✔ |
| Reuse receipt | — | request row | ✔ | uKYC presentation_binding | — | — |
| Consent artefact | — | digest | full | — | consent digest in receipt | — |
| Status | publishes | lists, anchors | fetched list | Apex status_signing | list digest in registry | ✔ |
| Audit | own | per-tenant chain | own | — | hash chain | checkpoint heads |

## 4. Nova's verification (`internal/verifier/reuse.go`)

| Check | Input | Cryptographic check | Failure |
|---|---|---|---|
| 1 Government signature | Apex's document, snapshot | Ed25519 under the government key the registry listed at the credential's receipt position, same environment | `SOURCE_KEY_UNKNOWN`, `SOURCE_SIGNATURE_INVALID` |
| 2 Apex attestation | attestation, snapshot | signature under Apex's registered credential key; issuer, credential id, credential digest, document key id all match | `REUSE_ATTESTATION_INVALID` |
| 3 Exact document | document, attestation, credential, opening | SHA-256(document) = attestation digest = opened document commitment = receipt digest | `REUSE_DOCUMENT_DIGEST_MISMATCH`, `SOURCE_COMMITMENT_DOES_NOT_OPEN`, `REUSE_RECEIPT_MISMATCH` |
| 4 Apex credential | credential, receipt, snapshot | `Verify`: signature, key active at issuance, registry receipt | `REUSE_CREDENTIAL_INVALID` + reasons |
| 5 Claims | openings | each value opens its salted commitment; at least one | `CLAIM_NOT_COMMITTED` |
| 6 uKYC anchor | credential, receipt | credential.anchor_commitment = receipt.anchor_commitment | `REUSE_ANCHOR_MISMATCH` |
| 7 Status | Apex status list | list signed by Apex status key, anchored, fresh; ACTIVE; within validity | `REUSE_CREDENTIAL_NOT_ACTIVE` |
| Subject continuity | control document | its government signature verifies; same subject as Apex's document | `REUSE_CONTROL_DOCUMENT_INVALID`, `REUSE_SUBJECT_MISMATCH` |
| Receipt | receipt, snapshot | signature under uKYC's root-certified presentation_binding key; request, audience, issuer, digests, consent, nonce, capture all match; not expired | `REUSE_RECEIPT_INVALID`, `REUSE_RECEIPT_MISMATCH`, `REUSE_AUTHORIZATION_EXPIRED` |
| 8 Presence now | Nova's own result, receipt | Nova's liveness and face match PASS, and the receipt's PASS for the same capture digest | `REUSE_PRESENCE_FAILED` |
| Package | one-time private key | HPKE open bound to request and authorization | `REUSE_PACKAGE_UNOPENABLE` |

Any failure rejects. There is no partial acceptance.

## 5. Failure handling

| Condition | Where | Result |
|---|---|---|
| Government signature invalid / key unknown or revoked | uKYC (control doc), Nova (both docs) | REFUSED / rejected |
| Person cannot prove source control | Nova's source pull fails | no request |
| Liveness fails / face ≠ document photo | uKYC before release; Nova check 8 | REFUSED, nothing released |
| Identity not recognised | uKYC step 4 | NO_ELIGIBLE_VERIFICATION |
| Ambiguous resolution | not possible: one resolution index → one anchor; several issuers → newest eligible credential | — |
| Credential revoked / expired / insufficient | uKYC step 5; Nova check 7 | NO_ELIGIBLE / rejected |
| Wrong scope | Apex store (claims not opened) | release refused |
| Authorization expired / replayed / wrong digest | Apex store | release refused → REFUSED ISSUER_STORE_UNAVAILABLE |
| Nonce replayed by Nova | uKYC step 1 | REFUSED NONCE_REPLAYED |
| Wrong Nova key | Nova | package unopenable |
| Apex store offline | uKYC step 7 | REFUSED ISSUER_STORE_UNAVAILABLE; no fallback copy exists |
| Attestation / Apex signature / anchor / receipt invalid | Nova | rejected; Nova reports REJECTED with reasons |

## 6. Components

| Component | Code |
|---|---|
| ReuseRequestService, ReleaseAuthorizationService, ReuseReceiptService | `internal/domain/institutionreuse` (`Service.Reuse`, `Service.Accept`) |
| IdentityResolutionService | `internal/domain/anchor` |
| GovernmentSignatureVerifier | `ovd.SourceDocumentVerifier` (uKYC), `verifier.VerifySourceDocument` (Nova) |
| Attestation, credential, document-commitment, anchor, status verifiers | `verifier.VerifyReuse` and its parts |
| Presence | `institutionreuse.Presence`; stand-in `standin.ReusePresence` (real engine P1.12) |
| InstitutionDocumentStore / CredentialStore / CaptureStore | `institution.Store` (one interface; `Mock` in-process); captures stay at the relier |
| ConsentService | consent artefact digest in the request and receipt; full record at Nova |

## 7. PostgreSQL (uKYC)

`reuse_requests` (request, relier, purpose, claims, document digest, control document digest, consent digest,
nonce digest — unique per relier, capture ref and digest, one-time key, anchor id (internal), issuer,
credential, liveness, face match, expiry, outcome, reason, accepted_at); `anchor_relationships` (pairwise
`rel_…` per anchor and institution); `identity_anchors`, `anchor_resolution_keys`; `credentials.attestation_digest`.
No document, video, claim value, opening or credential bytes for institution-custody records.

## 8. APIs

`POST /api/v1/reuse-requests` (relier, onboarding roles) and `POST /api/v1/reuse-requests/{id}/acceptance`.
Status lists are fetched from the existing anonymous `GET /api/v1/trust/status-lists/{issuer}/{list}`; the
registry snapshot from the existing trust routes.

## 9. Migration from holder-based reuse

New holder transfers are refused under institution custody (`HOLDER_CHANNEL_FROZEN`); existing transfers,
consents and links stay readable, withdrawable and challengeable. Legacy credentials (platform custody, no
attestation) are not eligible for reuse v2; they become eligible only after the historical export (steps
12–13).

## 10. Decentralized layer

Nothing changes in the registry for reuse. Later anchoring: credential digests (already logged), anchor
commitments (inside credentials now), issuer keys, checkpoint heads. Never documents, video, biometrics,
claims or customer records.

## 11. Answers

1. The original government-signed document is stored by **Apex**.
2. **Apex** signs the verification attestation.
3. The government signature proves the document was issued by the government and has not been altered.
4. Apex's attestation proves Apex verified **this exact document** (by digest) and issued this credential on it.
5. By `document_digest` inside the signed attestation, and by the salted document commitment inside the
   signed credential.
6. The exact document Apex verified and stored.
7. Nova receives **Apex's** document. Its own fresh pull is used only to prove control now, resolve the
   person, and check subject continuity.
8. SHA-256 of the received bytes equals the attestation's digest, the opened credential commitment and
   uKYC's receipt.
9. On Nova's fresh short video, checked by uKYC's presence provider before release, and by Nova.
10. The photo in the government-signed document.
11. No. No template is created or used.
12. No. It is sealed to Nova's one-time key.
13. No.
14. No.
15. No.
16. No. Only a reference and digest of Nova's capture.
17. No. Digest, status, receipt and attestation digest only.
18. See §7: digests, commitments, anchor and relationship metadata, request trail, status, audit.
19. The anchor binds a person (by a keyed hash of the government subject identifier) to each institution's
    pairwise relationship; the anchor commitment binds one block version's fingerprints, document digests
    and evidence references.
20. It is not selected (step 5); if revoked after release, Nova's status check fails.
21. REFUSED `ISSUER_STORE_UNAVAILABLE`; nothing is released, and no copy exists at uKYC to fall back on.
22. REFUSED before release; nothing of Apex's moves.
23. REFUSED at uKYC, and rejected by Nova if it reached it.
24. Nova rejects (`REUSE_ATTESTATION_INVALID` or `REUSE_CREDENTIAL_INVALID`).
25. Nova rejects (`REUSE_DOCUMENT_DIGEST_MISMATCH` or `SOURCE_COMMITMENT_DOES_NOT_OPEN`).
26. Consent in Nova's app, the source OTP, Nova's own video, uKYC resolution and authorization, Apex's
    sealed release, Nova's own verification.
27. Its own customer and KYC record, the document, attestation, credential and released claims, its consent,
    its video, and the `rel_…` reference.
28. Cryptographic trust data only: digests, commitments, keys, checkpoint heads.

## Not yet built

- `cmd/institution-node`: the store is in-process.
- Real video liveness and face matching (P1.12); the stand-in decides by capture reference.
- Relier policy and minimum-assurance selection are a hook (`WithRelyingPolicy`), not wired to stored policies.
- A full Nova identity block and reliance link from a v2 acceptance (today: the pairwise relationship only), and
  change propagation to Nova (step 10).
