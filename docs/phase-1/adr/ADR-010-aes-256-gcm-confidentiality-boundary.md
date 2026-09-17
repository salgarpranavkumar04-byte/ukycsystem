# ADR-010: AES-256-GCM Confidentiality Boundary with Envelope Encryption

- **Status:** Accepted (2026-09-16; proposed 2026-09-15)
- **Phase impact:** 1A (at-rest envelope, local keyring); Phase 2 (OpenBao, HPKE delivery, epoch KEKs); Phase 6 (KMS/HSM)
- **Related:** [07 §22](../07-encryption.md#22-aes-encryption)

## Context

Phase 1 stores real claim fields, document images and biometric templates. The baseline names
AES-256-GCM but omits AAD binding, the key hierarchy, rotation and purge semantics, and assumes "AES for the
transfer package" although Bank B shares no symmetric key ([00 H7](../00-baseline-critique.md#b-high-findings)).
The roadmap requires delivery via HPKE, not "AES with the bank's public key".

## Decision

- AES-256-GCM (Go stdlib) for payload classes C1–C8, with a DEK per object, 96-bit random nonces and STREAM chunking for large blobs.
- KEKs are per institution and per purpose (`pii`, `biometric`, `document`, `biometric_ephemeral`) behind a `KeyProvider` interface. Phase 1 implementation: per-institution local keyring files under `SECRETS_PATH`, refused in production.
- **Split AAD:** the data AAD binds tenant, institution, object type, object id, field, schema version and DEK id; the wrap AAD binds DEK id, owner, purpose, KEK id and version. KEK rotation rewraps without re-encrypting data.
- Decryption requires a purpose-of-use authorization and writes an audit record.
- Purge is crypto-shredding, with the backups/WAL caveat and epoch KEKs designed for Phase 2.
- Phase 1 delivery is in-platform materialisation re-encrypted under Bank B's KEK. HPKE push delivery is a Phase 2 contract.
- AES is **not** used for authenticity, authorization or issuer trust.

## Consequences

- **Positive:** no plaintext PII at rest; ciphertext cannot be swapped between contexts; custody can move to OpenBao without data migration.
- **Negative:** key files on the host in Phase 1 mean the operator can decrypt (trust statement); rewrap jobs to operate.
- **Neutral:** AES at rest moves earlier than the roadmap's Phase 2 encryption item in minimal form.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| Database-level encryption only (TDE / disk) | No per-object or per-institution isolation; no purpose-bound decryption |
| ChaCha20-Poly1305 | Equally sound; AES-256-GCM chosen per baseline and hardware acceleration |
| Single platform KEK | No institution isolation; shredding granularity lost |
