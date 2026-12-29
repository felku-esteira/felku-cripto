# Cryptographic agility and position on post-quantum cryptography

[Português](AGILIDADE-CRIPTOGRAFICA.pt.md) · [English](#english)

## English

This document summarizes how the Felku Cloud formats can change algorithms and which parts depend on asymmetric cryptography. Byte-level details are in the [specification](ESPECIFICACAO-CRIPTOGRAFICA.en.md).

### What does not depend on lattices or elliptic curves

- Files and metadata are encrypted with AES-256-GCM under keys derived with HKDF-SHA256 from a 32-byte master key generated on the device (sections 3 to 6).
- These primitives are symmetric. A quantum computer reduces the margin of exhaustive search on 256-bit keys (Grover's algorithm); the remaining margin is around 128 bits, which is still ample.
- The backup key has 136 random bits. It is symmetric, but its margin against a quantum computer is smaller than the master key's.
- Every file written by the apps uses YTEC v1, which has only symmetric components.

### Where asymmetric cryptography is used

| Format | Written by | Asymmetric component | Status |
|---|---|---|---|
| YTEC v1 | Apps | none | in use |
| YTEC v2 | Import server | X25519 (HPKE, RFC 9180) | in use; section 9.4 describes the exposure |
| YTPK, YTKE, YTEC v3 | Reference library | X25519 + ML-KEM, hybrid | specified and tested; the apps do not write these formats yet |

An adversary that stores YTEC v2 objects and later obtains a quantum computer able to solve the elliptic-curve discrete logarithm recovers each file key. The protection for those objects is re-encryption (section 9.4).

### How the design allows changing algorithms

- **Versioned formats.** Each format has an identifier and a version (section 12); the reader rejects unknown versions and schemes.
- **KEM scheme registry.** YTEC v3 identifies the scheme with a 2-byte field: `0x0001` (X25519 + ML-KEM-768), `0x0002` (X25519 + ML-KEM-1024, default), `0x00F0` (X25519 only, rejected as a downgrade) and `0x0101` (reserved for a third KEM) (sections 10.1 and 10.8).
- **Hybrid.** The combiner follows the UG combiner of draft-irtf-cfrg-hybrid-kems (section 10.1). Under that combiner's assumptions, the derived secret remains protected as long as at least one of the two components holds.
- **Re-wrapping.** Each file key is random and wrapped in an envelope; changing the wrapping algorithm does not require re-encrypting the content (section 10.7).
- **Pinned parameters.** ML-KEM comes from `@noble/post-quantum` 0.7.1, a pinned version checked against the NIST ACVP vectors.

### Position

NIST standardized ML-KEM as FIPS 203 in August 2024. We follow cryptanalysis publications on structured lattices and guidance from bodies such as NIST, NSA and NCSC. If a parameter or algorithm changes, the design above allows publishing a new scheme, reading the old formats and re-wrapping keys.

Questions and reports: `SECURITY.md`.
