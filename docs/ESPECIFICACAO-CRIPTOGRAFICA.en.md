# Felku Cloud: cryptographic specification

Revision of 2026-12-29. This is a translation of `ESPECIFICACAO-CRIPTOGRAFICA.pt.md`; if they differ, the Portuguese version prevails.

## 1. Scope

This document specifies the formats Felku Cloud uses to encrypt files, thumbnails and metadata, the key derivation, and the recovery formats:

- YTEC v1 (files and thumbnails uploaded from the device), YTMD v1 and meta v1 (metadata), hash_conta, BIP39 and YTRK v1 (recovery);
- YTEC v2, with the file key sealed by HPKE, written by the import server;
- YTPK v1, YTKE v1 and YTEC v3, with an X25519 + ML-KEM hybrid KEM (section 10).

Out of scope: transport (TLS) and account authentication. The code of the apps (iOS and Android) and of the server is not part of this repository; their behavior described here is marked as such, and section 14 summarizes the operating assumptions.

Implementations in this repository:

| File | Contents | Dependencies |
|---|---|---|
| `reference/referencia.mjs` (abbreviated `ref`) | YTEC v1, meta v1, hash_conta, BIP39, YTRK v1, YTMD v1, YTEC v2 | `node:crypto` only |
| `src/selo.ts` | YTEC v2 | WebCrypto only |
| `src/chave-reserva.ts`, `src/metadados.ts` | YTRK v1 and backup-key parsing, YTMD v1 | WebCrypto only |
| `src/kem-hibrido.ts`, `src/ytec-v3.ts` | YTPK v1, YTKE v1, YTEC v3 | `@noble/*` |

References of the form `file:line` point to files in this repository. Identifiers in code are in Portuguese (`mestra` = master key, `chave_arquivo` = file key, `selo` = seal, `compromisso` = commitment, `núcleo` = core).

## 2. Notation

- `a || b`: byte concatenation. In layout tables, `a | b` lists consecutive fields.
- `u16(n)`, `u32(n)`: unsigned big-endian integer of 2 and 4 bytes.
- `pref(x) = u16(len(x)) || x`.
- `x[a..b)`: bytes of `x` with index `a` to `b - 1`. "Bytes a-b" in tables is inclusive at both ends.
- Quoted literals (`"YTEC"`, `"ytem/v1/meta"`) denote their UTF-8 bytes. Hexadecimal values appear as `01` or `0x0002`.
- `HKDF(ikm, salt, info, L)`: HKDF-SHA256 (RFC 5869), extract and expand.
- `HMAC(k, m)`: HMAC-SHA256 (RFC 2104).
- `AEAD(k, n, aad, m)`: AES-256-GCM (NIST SP 800-38D) with a 12-byte nonce; the output is `ciphertext || tag`, with a 16-byte tag.
- `mestra`: 32-byte master key (section 4).
- `key_id`: subkey generation. In binary formats, `u32(key_id)`; in text labels, decimal.
- `user_id`: account identifier (UUID). The encoding differs by format and is stated at each use.

Domain-separation labels (for example `"ytem/v1/meta"`) are part of the format. Changing a label makes stored data unreadable; they are therefore fixed.

## 3. Primitives

| Function | Algorithm | Standard | Code |
|---|---|---|---|
| AEAD | AES-256-GCM, 12-byte nonce, 16-byte tag | NIST SP 800-38D | `ref:20-32` |
| KDF | HKDF-SHA256 | RFC 5869 | `ref:15-17` |
| MAC | HMAC-SHA256 | RFC 2104 | `ref:107` |
| Hash | SHA-256; SHA3-256 (section 10) | FIPS 180-4; FIPS 202 | |
| Key agreement | X25519 | RFC 7748 | `ref:154-155` |
| Seal (v2) | HPKE, base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM | RFC 9180 | `src/selo.ts:78-124` |
| KEM (section 10) | ML-KEM-768, ML-KEM-1024 | NIST FIPS 203 | `src/kem-hibrido.ts:48-51` |
| Randomness | `SecRandomCopyBytes` (iOS), `SecureRandom` (Android), `crypto.getRandomValues` (`src/`) | | app code, not published |

## 4. Master key and subkeys

### 4.1 Generation and storage

App behavior.

- 32 bytes from the system random generator (`SecRandomCopyBytes` on iOS, `SecureRandom` on Android), generated on the device on first use when no master key is stored.
- iOS: Keychain, `kSecClassGenericPassword`, account `mestra`, `kSecAttrSynchronizable = true`, `kSecAttrAccessibleAfterFirstUnlock`. The master key is synchronized through iCloud Keychain; whoever controls the iCloud account or the unlocked device obtains the master key.
- Android: the master key is encrypted by a non-exportable AES-256 Android Keystore key and stored in private SharedPreferences. A copy is stored in Google Block Store, in the YTBS v1 wrap (section 4.3).
- No format in this specification carries the master key in the clear. The server receives only the YTRK wrap (section 8.2).
- The master key is not rotated. A new `key_id` yields new subkeys from the same master key.

### 4.2 Subkey derivation

```
subkey(use, key_id) = HKDF(mestra, "ytem/cripto/v1", "ytem/v1/" || use || "/" || decimal(key_id), 32)
```

Code: `ref:15-17`; `src/selo.ts:55-59` (equivalent, with a single expand block).

| `use` | Purpose | Section |
|---|---|---|
| `envelope` | encrypts the file key in YTEC v1 | 5 |
| `meta` | meta v1 | 6.1 |
| `metadados` | YTMD v1 | 6.2 |
| `dedup` | hash_conta and hash_sha_conta | 7 |
| `selo` | X25519 scalar of the v2 seal key pair | 9.1 |
| `ancora` | key of the registration commitment (v2 and YTPK) | 9.1, 10.5 |

The other derivations that use the salt `"ytem/cripto/v1"` have labels with distinct prefixes (sections 4.3, 8.2 and 10.2).

### 4.3 YTBS v1 (master key copy in Google Block Store, Android)

| Bytes | Field |
|---|---|
| 0-3 | `"YTBS"` |
| 4 | version, `01` |
| 5 | reserved, `00` |
| 6-17 | nonce (12) |
| 18-65 | `AEAD(k_bs, nonce, ytbs[0..6), mestra)`: 32 + 16 |

`k_bs = HKDF(ikm = "ytem/blockstore/v1", "ytem/cripto/v1", "", 32)`. The key derives from a public label: YTBS provides version identification and integrity checking, and the copy's confidentiality comes from Block Store. The app enables the Block Store cloud copy only when `isEndToEndEncryptionAvailable()` returns true (Android 9 or later, with a screen lock); otherwise the copy serves only direct device-to-device transfer.

The Block Store copy is not deleted when the account is deleted.

## 5. YTEC v1

Format of files and thumbnails uploaded from the device. Code: `ref:35-92`.

```
object  = header (80) || block_0 || ... || block_(n-1)
block_i = AEAD(file_key, nonce_i, aad_i, plaintext_i)
```

Header:

| Bytes | Field |
|---|---|
| 0-3 | `"YTEC"` |
| 4 | version, `01` |
| 5 | type: `00` file, `01` thumbnail |
| 6 | log2 of the block size |
| 7 | reserved, `00` |
| 8-11 | `u32(key_id)` |
| 12-19 | base nonce (8 random bytes) |
| 20-31 | envelope nonce (12 random bytes) |
| 32-79 | envelope: encrypted file key (32) and tag (16) |

Construction:

1. `file_key`: 32 random bytes per file. The thumbnail uses the same `file_key` in its own object, with its own header. Every header, including the thumbnail's, gets a base nonce and an envelope nonce drawn at write time, so the (key, nonce) pairs of the file and of the thumbnail are distinct.
2. Envelope: `AEAD(subkey("envelope", key_id), envelope_nonce, header[0..20), file_key)`.
3. `nonce_i = base_nonce || u32(i)`.
4. `aad_i = header (80 bytes) || final`, with `final = 01` on the last block and `00` on the others.
5. `plaintext_i` are consecutive slices of `2^log2` bytes. The last block holds 1 to `2^log2` bytes; an empty file produces a single block with 0 bytes of plaintext.
6. Object size: `80 + n × 16 + len(plaintext)`, with `n = max(1, ceil(len(plaintext) / 2^log2))`.

Writers use `log2 = 22` (4 MiB blocks). Readers accept 6 to 26.

Reading (`ref:73-89`): the plaintext length is not stored. A block is the final one when at most `2^log2 + 16` bytes remain; otherwise the reader consumes `2^log2 + 16` bytes. Consequences:

- the whole header is authenticated in the AAD of every block;
- reordered or repeated blocks fail, because the index is part of the nonce;
- truncation at a block boundary fails, because the block read as final was encrypted with `final = 00`.

The original file size is in the encrypted metadata, not in the header. The block counter is `u32`; objects with more than 2^32 blocks cannot be represented.

AES-GCM does not provide key commitment: a tag does not identify a single key. YTEC v1 adds no commitment. YTEC v3 does (section 10.6).

## 6. Metadata

### 6.1 Meta v1

Format preceding YTMD, kept for reading. Code: `ref:94-105`.

```
pre  = 01 || u32(key_id)
blob = pre || nonce (12) || AEAD(subkey("meta", key_id), nonce, pre || "ytem/v1/meta", json)
```

The plaintext is UTF-8 JSON with name, date, type, mime, width, height, duration, original size, origin and path. The nonce is 12 random bytes per encryption. Since all metadata under one `key_id` use the same subkey with a random 96-bit nonce, the limit of 2^32 encryptions per key from NIST SP 800-38D, section 8.3, applies. There is no padding: the blob size reveals the JSON size.

### 6.2 YTMD v1

Format written by the apps for the metadata of encrypted items. Code: `ref:292-320`; `src/metadados.ts`.

| Bytes | Field |
|---|---|
| 0-3 | `"YTMD"` |
| 4 | version, `01` |
| 5 | reserved, `00` |
| 6-9 | `u32(key_id)`, `key_id ≥ 1` |
| 10-21 | nonce (12) |
| 22- | `AEAD(subkey("metadados", key_id), nonce, blob[0..10) || "ytem/v1/metadados", padded_json)` |

The JSON is padded with spaces (`0x20`) to the next multiple of 256 bytes; the plaintext size is between 256 and 4096 bytes. In addition to the meta v1 fields, the JSON carries folder, modification date and `cab`, the SHA-256 of the object's YTEC header (80 or 100 bytes). On download, the app compares `cab` with the SHA-256 of the received header and rejects the file when they differ; metadata without `cab` (meta v1) is accepted.

## 7. Content equality

```
hash_conta     = HMAC(subkey("dedup", key_id), original_plaintext)                              (ref:107)
hash_sha_conta = HMAC(subkey("dedup", key_id), "ytem/v2/hc" || SHA-256(original_plaintext))     (ref:227)
```

Both are computed on the device. The server keeps a unique index `(user_id, hash_conta)`. The value tells the server when two items in the same account and under the same `key_id` have identical content. It does not reveal the content's SHA-256, and values from different accounts are not comparable, because the master keys differ.

## 8. Recovery

### 8.1 24 words (BIP39)

The BIP39 entropy is the master key itself: 256 bits plus 8 checksum bits (first byte of `SHA-256(mestra)`), as 24 words of 11 bits. There is no derivation and no BIP39 passphrase; the words are an encoding of the master key. English and Portuguese word lists are in `vectors/bip39/`. Parsing ignores accents and case. Code: `ref:111-135`.

### 8.2 Backup key and YTRK v1

Code: `ref:231-288`; `src/chave-reserva.ts`.

```
S    = 17 random bytes (136 bits)
conf = SHA-256("ytem/rec/v1/checksum" || S)[0..3)
key  = base32(S || conf)
KEK  = HKDF(S, "ytem/cripto/v1", "ytem/v1/recuperacao/kek" || 00 || user_id || key_id_16, 32)
```

- `S` is drawn at random; an `S` whose 17 bytes are all equal is refused at generation and when wrapping.
- `base32`: the 20 bytes of `S || conf`, read as a 160-bit big-endian integer, become 32 symbols from the alphabet `23456789ABCDEFGHJKLMNPQRSTUVWXYZ`, shown as 8 groups of 4 separated by `-`.
- `user_id`: the 16 bytes of the UUID. `key_id_16` (`id_chave` in code): 16 bytes.

Parsing a typed key:

1. Upper-case and remove spaces, line breaks, `-`, `.`, `,`, `;` and the characters U+2010 to U+2015. No other character is converted.
2. Reject a character outside the alphabet (`chave_caractere`, with the group number) and a length other than 32 (`chave_tamanho`).
3. If `conf` matches, the parsed key is the only candidate.
4. Otherwise, generate the correction candidates: the 992 single-symbol substitutions (32 positions × 31 symbols) and the swaps of two distinct adjacent symbols (up to 31), keeping those that pass the check. No candidate: `chave_digitacao`.
5. A candidate is accepted only if it opens the wrap; if more than one opens it, none is accepted.

YTRK v1 wrap (84 bytes):

| Bytes | Field |
|---|---|
| 0-3 | `"YTRK"` |
| 4 | version, `01` |
| 5 | algorithm, `01` |
| 6-7 | reserved, `00 00` |
| 8-23 | `key_id_16` |
| 24-35 | nonce (12) |
| 36-83 | `AEAD(KEK, nonce, ytrk[0..36) || user_id, mestra)`: 32 + 16 bytes |

The server stores only the wrap and validates its format. Whoever holds the wrap and the backup key obtains the master key.

There is no slow KDF: resistance to exhaustive search comes from the 136 bits of `S`, which is drawn at random, not chosen. Since the master key is not rotated, an old wrap still opens the master key with its matching backup key after a new backup key is issued.

## 9. YTEC v2

The file key is sealed to a public key of the device, which lets the server encrypt without knowing the master key. Written by the import server (HPKE seal on arrival); implemented in the apps' reader and in the server. Code: `src/selo.ts`; independent reference: `ref:139-227`.

### 9.1 Seal key pair and registration

```
sk_selo     = subkey("selo", key_id)                        (X25519 scalar, 32 bytes)
pk_selo     = X25519(sk_selo, 9)
commitment  = HMAC(subkey("ancora", key_id), "ytem/v2/selo" || user_id || u32(key_id) || pk_selo)
```

`user_id` in UTF-8. Code: `src/selo.ts:127-135`. The server stores `(pk_selo, commitment)`. `conferirRegistro` (`src/selo.ts:137-141`) recomputes both values from the master key; any mismatch yields `selo_trocado`.

### 9.2 Header and blocks

| Bytes | Field |
|---|---|
| 0-3 | `"YTEC"` |
| 4 | version, `02` |
| 5 | type |
| 6 | log2 of the block size (6 to 26) |
| 7 | reserved, `00` |
| 8-11 | `u32(key_id)` |
| 12-19 | base nonce |
| 20-51 | `enc`: HPKE ephemeral public key (32) |
| 52-99 | sealed `file_key`: 32 + 16 |

Each object gets a `file_key` and a base nonce drawn by the server at the start of the import. Sealing: `SealBase(pk_selo, info = "ytem/v2/selo/arquivo", aad = header[0..20), pt = file_key)`, per RFC 9180, sections 5.1 and 6.1 (`src/selo.ts:146-166`). Blocks follow section 5, with the 100-byte header in the AAD (`src/selo.ts:169-172`). An all-zero X25519 output is rejected (RFC 7748, section 6.1).

### 9.3 Metadata v2 and hash_sha_conta

```
pre  = 02 || u32(key_id)
blob = pre || enc (32) || SealBase(pk_selo, info = "ytem/v2/selo/meta", aad = pre, pt = json)
```

Code: `src/selo.ts:207-216`. The JSON may include `sha256Original`; deduplication uses `hash_sha_conta` (section 7), computed on the device.

### 9.4 Properties

- The server seals during import; the device opens.
- HPKE base mode does not authenticate the sender: anyone holding `pk_selo` can produce v2 objects the device will open.
- X25519 is the only asymmetric component. An adversary who stores v2 objects and later obtains a quantum computer able to solve the elliptic-curve discrete logarithm recovers the file key. Stored v2 objects are protected against this only by re-encryption.

## 10. Hybrid formats: YTPK, YTKE and YTEC v3

Formats with an X25519 + ML-KEM hybrid KEM, defined in this specification and implemented in TypeScript (`src/kem-hibrido.ts`, `src/ytec-v3.ts`). ML-KEM comes from `@noble/post-quantum` 0.7.1, a version pinned in `package.json:15` and checked against the NIST ACVP vectors for ML-KEM-768 and ML-KEM-1024 (`test/pq-kem.test.mjs`).

### 10.1 Schemes and combiner

| Scheme | Components | `ek_PQ` | `ct_PQ` | Label | Reading |
|---|---|---|---|---|---|
| `0x0001` | X25519 + ML-KEM-768 | 1184 | 1088 | `"ytem/kem/1/x25519-mlkem768"` | accepted |
| `0x0002` | X25519 + ML-KEM-1024 (default) | 1568 | 1568 | `"ytem/kem/1/x25519-mlkem1024"` | accepted |
| `0x00F0` | X25519 only | | | | refused: `rebaixamento` (downgrade) |
| `0x0101` | reserved (X25519 + ML-KEM-1024 + HQC) | | | | refused: `esquema` |
| others | | | | | refused: `esquema` |

Code: `src/kem-hibrido.ts:36-58`. X25519 components: public key, ciphertext (ephemeral public key) and shared secret of 32 bytes.

Encapsulation, with `r` of 64 random bytes (`src/kem-hibrido.ts:146-172`):

```
(ct_PQ, ss_PQ) = ML-KEM.Encaps(ek_PQ, m = r[0..32))
ct_T           = X25519(r[32..64), 9)
ss_T           = X25519(r[32..64), ek_T)        (all-zero output: error)
ss             = SHA3-256(ss_PQ || ss_T || ct_PQ || ct_T || ek_PQ || ek_T || label)
ct             = ct_PQ || ct_T
```

The combiner (`src/kem-hibrido.ts:84-86`) follows the UG combiner of draft-irtf-cfrg-hybrid-kems-12, section 5.1.3. All fields have a fixed length per scheme, the label comes last, and no label is a suffix of another. ML-KEM.Encaps applies the encapsulation-key modulus check (FIPS 203, section 7.2); decapsulation uses implicit rejection. The construction is not compatible with X-Wing.

### 10.2 Key pair derived from the master key

```
seed_PQ = HKDF(mestra, "ytem/cripto/v1", "ytem/v3/kem/" || hex4(scheme) || "/mlkem/" || decimal(key_id), 64)
sk_T    = HKDF(mestra, "ytem/cripto/v1", "ytem/v3/kem/" || hex4(scheme) || "/x25519/" || decimal(key_id), 32)
(ek_PQ, dk_PQ) = ML-KEM.KeyGen(d || z = seed_PQ)
ek_T    = X25519(sk_T, 9)
```

`hex4`: 4 lowercase hexadecimal digits. `key_id` from 1 to 2^32 - 1. Code: `src/kem-hibrido.ts:120-131`. The pair is deterministic: whoever recovers the master key (section 8) recovers the pair. The labels are distinct from those of the v2 seal key pair.

### 10.3 YTPK v1

Header shared by YTPK and YTKE (12 bytes): `magic (4) | 01 | u16(scheme) | 00 | u32(key_id)`.

```
YTPK = header("YTPK") || ek_PQ || ek_T (32)
```

The length must be exact: 1228 bytes (`0x0001`) or 1612 bytes (`0x0002`). Code: `src/kem-hibrido.ts:98-111`.

### 10.4 YTKE v1

```
hdr     = header("YTKE")
k || n  = HKDF(ss, "ytem/v3/selo", "ytem/v3/selo/aead" || pref(use) || hdr, 44)      (k: 32 bytes, n: 12 bytes)
YTKE    = hdr || ct_PQ || ct_T || AEAD(k, n, hdr || pref(use) || pref(aad), plaintext)
```

`use` is 1 to 255 bytes; `aad` is at most 65535 bytes. With a 32-byte plaintext, YTKE is 1180 bytes (`0x0001`) or 1660 bytes (`0x0002`). Code: `src/kem-hibrido.ts:196-252`.

Validation order when opening: structure; policy (section 10.7); scheme equal to the key pair's (else `rebaixamento`); `key_id` equal to the key pair's (else `geracao`); length; KEM; tag (failure: `selo`).

### 10.5 Public key registration

```
commitment = HMAC(subkey("ancora", key_id), "ytem/v3/kem/registro" || pref(user_id) || YTPK)
```

`user_id` in UTF-8. The subkey is the same as for the v2 registration, with a distinct label. `conferirRegistro` requires a valid YTPK, scheme and `key_id` equal to the expected ones, a public key equal to the one derived from the master key, and a valid commitment; otherwise `selo_trocado`. Code: `src/kem-hibrido.ts:259-275`.

### 10.6 YTEC v3

Core (52 bytes):

| Bytes | Field |
|---|---|
| 0-3 | `"YTEC"` |
| 4 | version, `03` |
| 5 | type |
| 6 | log2 of the block size (6 to 26) |
| 7 | reserved, `00` |
| 8-11 | `u32(key_id)` |
| 12-19 | base nonce |
| 20-51 | commitment |

```
commitment = HMAC(file_key, label_c || core[0..20)),   label_c = "ytem/v3/compromisso"
envelope   = YTKE(use = "ytem/v3/selo/arquivo", aad = core || user_id, plaintext = file_key)
object     = core || u16(len(envelope)) || envelope || block_0 || ... || block_(n-1)
nonce_i    = base_nonce || u32(i)
aad_i      = core || final
```

`user_id` in UTF-8. The envelope length must be exactly that of a YTKE with a 32-byte plaintext under the stated scheme. The envelope is not part of the blocks' AAD. Code: `src/ytec-v3.ts:32-78`.

Opening (`src/ytec-v3.ts:57-100`): parse the structure, open the envelope under the policy, check the commitment before the first block (`compromisso` on failure), and read the blocks as in section 5. The commitment binds the core to a single `file_key` and compensates for the lack of key commitment in AES-GCM: an envelope that yields a different key is refused before any block is read. As in YTEC v2, the envelope does not authenticate the sender; anyone holding the public key can produce valid v3 objects.

After a rewrap, the core's `key_id` remains that of the original write; the effective `key_id` is the envelope's.

### 10.7 Policy and rewrap

The reader states the schemes accepted in the context, usually exactly the registered scheme (`src/kem-hibrido.ts:182-185`). A scheme outside the list, an empty list, or a list containing `0x00F0` yields `rebaixamento`.

- Server, without a key: `reembrulhar` validates the object structure, the new envelope structure and the policy, and replaces only the envelope (`src/ytec-v3.ts:106-111`). The server cannot verify that the new envelope opens.
- Device: `novoEnvelopeParaObjeto` opens the current envelope, checks the commitment and seals the same `file_key` to the new public key (`src/ytec-v3.ts:115-119`). Blocks are not re-encrypted.

### 10.8 Reserved identifiers

`0x0101` is reserved for a scheme with X25519, ML-KEM-1024 and HQC; readers refuse it with `esquema`.

## 11. Reader validation

Every reader rejects the whole input when any check fails. The implementations in this repository return plaintext only after all tags are verified, and error messages carry only a code. A reader that releases blocks as it authenticates them (for example, for range reads) detects truncation only at the final block.

| Format | Rejects | Code |
|---|---|---|
| YTEC v1 | fewer than 80 bytes; magic; version ≠ `01`; type > `01`; log2 outside 6-26; byte 7 ≠ `00`; envelope tag; fewer than 16 bytes remaining; block tag | `ref:41-89` |
| meta v1 | fewer than 33 bytes; version ≠ `01`; tag | `ref:99-105` |
| YTMD v1 | magic; fewer than 38 bytes; version ≠ `01`; byte 5 ≠ `00`; `key_id` = 0; tag | `ref:307-320` |
| YTRK v1 | length ≠ 84; magic; version or algorithm ≠ `01`; bytes 6-7 ≠ `00`; tag | `ref:277-288` |
| Typed backup key | character outside the alphabet; length ≠ 32; check fails with no correction candidate | `ref:240-269` |
| YTEC v2 | magic; version ≠ `02`; fewer than 100 bytes; invalid type, reserved byte or log2; all-zero X25519 output; tag | `src/selo.ts:152-202` |
| YTPK, YTKE | magic; version ≠ `01`; byte 7 ≠ `00`; unknown scheme or `0x00F0`; length other than the exact one | `src/kem-hibrido.ts:98-111`, `src/kem-hibrido.ts:219-225` |
| YTEC v3 | magic; version ≠ `03`; invalid type, reserved byte or log2; truncated or inexact envelope; policy; commitment; tag | `src/ytec-v3.ts:35-100` |

## 12. Versioning

Every binary format starts with a 4-byte magic followed by a version byte; meta v1 and meta v2 are identified by the first byte (`01` or `02`). YTEC v1, v2 and v3 share the magic `"YTEC"` and differ in byte 4; each reader refuses the other versions with `versao`. Reserved bytes must be `00`. In YTPK and YTKE, the `u16(scheme)` field allows new KEMs without a new format version.

| Format | Produced by | Read by |
|---|---|---|
| YTEC v1 | apps (upload from the device) | apps, web |
| YTMD v1 | apps | apps, web |
| meta v1 | (earlier format) | apps, web |
| YTEC v2, meta v2 | import server (HPKE seal on arrival) | apps, web |
| YTRK v1 | apps | apps, web |
| YTBS v1 | Android app | Android app |
| YTPK v1, YTKE v1, YTEC v3 | `src/` | `src/` |

## 13. Security considerations

### 13.1 Data visible to the server

| Data | Basis |
|---|---|
| Encrypted object size and SHA-256 of the ciphertext | server behavior |
| Item count, upload dates and times | server behavior |
| Metadata blob size: a multiple of 256 bytes for YTMD; exact for meta v1 | section 6 |
| `hash_conta`: content equality within the account | section 7 |
| `origem` (`galeria` or `arquivos`), link request, `formato`, `cifrado`, presence of a thumbnail | server behavior |
| For WhatsApp media: that the item belongs to a conversation, and in how many conversations the same media appears | server behavior |
| IP address of connections | transport |
| Account identifier, present in the path of every object in storage | server behavior |
| During imports: the source provider | server behavior |
| `pk_selo` and registration commitment | section 9.1 |
| During imports: plaintext content during the import, and the file name at the provider | section 13.2 |

For encrypted items, the server rejects name, type, mime, dates, dimensions, duration and path in the clear. The storage object name is a random `o_<uuid>`; in the default configuration, the server refuses the earlier name format, `arq_<SHA-256 of the original>`.

### 13.2 Imports

Imports from Google Photos, Google Drive, Dropbox and OneDrive transit the import server, which writes YTEC v2 with the HPKE seal applied on arrival. The server downloads the file from the provider, generates `file_key`, seals it to `pk_selo` (section 9) and encrypts the content. To allow resuming multipart uploads, the server stores `file_key` encrypted under a key held by the server. That copy is deleted when the import completes, fails or is cancelled, and by a cleanup job after 7 days; while it exists, whoever controls the server key can decrypt the file. The providers' OAuth tokens are stored in the database, encrypted under the same server key.

In the default configuration, the server requires the seal public key to start an import and refuses requests without it (`selo-obrigatorio`).

### 13.3 Data not visible to the server

- The master key, the 24 words and the backup key. The server stores only the YTRK wrap.
- The `file_key` of files uploaded from the device. For imports, the temporary copy in section 13.2 applies.
- For files uploaded from the device: content, name, folder, path, type, mime, capture and modification dates, dimensions, duration and the original's SHA-256.

### 13.4 Outside the security model

- An unlocked device under a third party's control; an iCloud account under a third party's control, since the master key is synchronized through iCloud Keychain.
- Losing the device, the backup key and the 24 words together. There is no server-side recovery.
- The exact original size, computed from the encrypted object size (fixed header plus 16 bytes per 4 MiB block), and the access pattern (times, frequency, network).
- Import content while it is processed on the server (section 13.2).
- Sender authentication: the v2 seal and YTKE do not identify who sealed; an active server can produce imported items.
- Metadata without `cab` (meta v1) is not bound to the object (section 6.2).
- Stored v2 objects against a future quantum adversary (section 9.4).
- Key commitment in YTEC v1 (section 5).
- Transport (TLS) and long-term signatures.

## 14. Scope and assumptions

- The specification describes formats and protocols. Conformance of an implementation is checked with the vectors in section 15.
- YTEC v1: written by the apps, which encrypt uploaded files on the device, with YTMD v1 metadata.
- YTEC v2: written by the import server (HPKE seal on arrival), implemented in the reader and in the server.
- The server observes size, dates, item count, content equality within the account, and IP address (section 13.1).
- Recovery requires one of: a device holding the master key, a synchronized copy (iCloud Keychain or Block Store), the 24 words, or the backup key with the YTRK wrap.
- YTPK, YTKE and YTEC v3: specified and implemented in `src/`.

## 15. Test vectors

| File | Contents | Origin | Test |
|---|---|---|---|
| `vectors/cripto-vetores.json` | subkeys, YTEC v1 objects, meta v1, hash_conta, 24 words, backup key and YTRK (`recuperacao`), YTEC v2 (`selo`) | `reference/gerar-vetores.mjs`, `reference/gerar-vetores-selo.mjs` | `test/formato.test.mjs`, `test/chave-reserva.test.mjs`, `test/selo.test.mjs` |
| `vectors/metadados-vetores.json` | YTMD v1: subkey, padding, `cab`, blobs and negative cases | `reference/gerar-vetores-ytmd.mjs` | `test/metadados.test.mjs` |
| `vectors/cripto-pq-vetores.json` | YTPK v1, YTKE v1, YTEC v3 | `reference/gerar-vetores-pq.mjs` | `test/pq-ytec3.test.mjs` |
| `vectors/hpke-rfc9180-vetores.json` | RFC 9180, base mode, X25519, AEAD AES-128-GCM and AES-256-GCM | cfrg/draft-irtf-cfrg-hpke repository | `test/hpke-aes128.test.mjs`, `test/selo.test.mjs` |
| `vectors/mlkem-nist-acvp-vetores.json` | ML-KEM-768 and ML-KEM-1024: keyGen, encapsulation, decapsulation, key check | NIST ACVP-Server | `test/pq-kem.test.mjs` |
| `vectors/bip39/` | BIP39 word lists in English and Portuguese | BIP39 | `test/formato.test.mjs` |

All binary values are hexadecimal. Inputs are fixed; no value is a secret. The tests regenerate `cripto-vetores.json` and `metadados-vetores.json` and require the result to be identical to the stored files.

YTEC v2, YTRK, YTMD, YTPK, YTKE and YTEC v3 are checked by two independent implementations: the `node:crypto` reference (`reference/` or the test itself) and the TypeScript modules (`src/`). YTEC v1, meta v1, hash_conta and BIP39 are checked by the reference. For YTRK, the tests also cover parsing of a typed key, correction of one symbol and of two swapped neighbors (`recuperacao.conserto`), and rejections (`recuperacao.recusa`).
