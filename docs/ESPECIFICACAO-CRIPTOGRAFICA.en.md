# Felku Cloud: cryptographic specification

Revision of 2026-12-02. This is a translation of `ESPECIFICACAO-CRIPTOGRAFICA.pt.md`; if they differ, the Portuguese version prevails.

## 1. Scope

This document specifies the formats Felku Cloud uses to encrypt files, thumbnails and metadata, the key derivation, and the recovery formats:

- YTEC v1 and meta v1 (in use), YTMD v1 (reading implemented, writing disabled), hash_conta, BIP39 and YTRK v1;
- YTEC v2, with the file key sealed by HPKE, for imports;
- proposal 1.3: YTPK v1, YTKE v1 and YTEC v3, with an X25519 + ML-KEM hybrid KEM. Not used in production.

Out of scope: transport (TLS), account authentication, and the code of the apps (iOS and Android) and of the server. These components implement this specification but are not published in this repository. Statements about their behavior are identified as such; those not verified are listed in section 14.

Implementations in this repository:

| File | Contents | Dependencies |
|---|---|---|
| `reference/referencia.mjs` (abbreviated `ref`) | YTEC v1, meta v1, hash_conta, BIP39, YTRK v1, YTMD v1, YTEC v2 | `node:crypto` only |
| `src/selo.ts` | YTEC v2 | WebCrypto only |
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
| Hash | SHA-256; SHA3-256 (proposal 1.3) | FIPS 180-4; FIPS 202 | |
| Key agreement | X25519 | RFC 7748 | `ref:154-155` |
| Seal (v2) | HPKE, base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM | RFC 9180 | `src/selo.ts:78-124` |
| KEM (proposal 1.3) | ML-KEM-768, ML-KEM-1024 | NIST FIPS 203 | `src/kem-hibrido.ts:48-51` |
| Randomness | `SecRandomCopyBytes` (iOS), `SecureRandom` (Android), `crypto.getRandomValues` (`src/`) | | app code, not published |

## 4. Master key and subkeys

### 4.1 Generation and storage

App behavior; code not published.

- 32 bytes from the system random generator, generated on the device on first use when no master key is stored.
- iOS: Keychain, `kSecClassGenericPassword`, account `mestra`, `kSecAttrSynchronizable = true`, accessible after first unlock. The master key is synchronized through iCloud Keychain; whoever controls the iCloud account or the unlocked device obtains the master key.
- Android: the master key is encrypted by a non-exportable AES-256 Android Keystore key and stored in private SharedPreferences. Google Block Store is not used. The Keystore key does not leave the device; moving to another Android device requires the 24 words or the backup key.
- The master key is not sent to the server.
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
| `ancora` | key of the registration commitment (v2 and proposal 1.3) | 9.1, 10.5 |

The other derivations that use the salt `"ytem/cripto/v1"` have labels with distinct prefixes (sections 8.2 and 10.2).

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

1. `file_key`: 32 random bytes per file. The thumbnail uses the same `file_key`; the thumbnail's base nonce must therefore be drawn independently of the file's base nonce.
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

Format currently written. Code: `ref:94-105`.

```
pre  = 01 || u32(key_id)
blob = pre || nonce (12) || AEAD(subkey("meta", key_id), nonce, pre || "ytem/v1/meta", json)
```

The plaintext is UTF-8 JSON with name, date, type, mime, width, height, duration, original size, origin and path. The nonce is 12 random bytes per encryption. Since all metadata under one `key_id` use the same subkey with a random 96-bit nonce, the limit of 2^32 encryptions per key from NIST SP 800-38D, section 8.3, applies. There is no padding: the blob size reveals the JSON size.

### 6.2 YTMD v1

Reading implemented in the apps; writing disabled by configuration. Code: `ref:272-300`.

| Bytes | Field |
|---|---|
| 0-3 | `"YTMD"` |
| 4 | version, `01` |
| 5 | reserved, `00` |
| 6-9 | `u32(key_id)`, `key_id ≥ 1` |
| 10-21 | nonce (12) |
| 22- | `AEAD(subkey("metadados", key_id), nonce, blob[0..10) || "ytem/v1/metadados", padded_json)` |

The JSON is padded with spaces (`0x20`) to the next multiple of 256 bytes; the plaintext size is between 256 and 4096 bytes. In addition to the meta v1 fields, the JSON carries folder, modification date and `cab`, the SHA-256 of the object header. The `cab` field binds the metadata to the object, but the apps do not yet check it on download (section 14).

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

Code: `ref:231-268`.

```
S    = 17 random bytes (136 bits)
conf = SHA-256("ytem/rec/v1/checksum" || S)[0..3)
key  = base32(S || conf)
KEK  = HKDF(S, "ytem/cripto/v1", "ytem/v1/recuperacao/kek" || 00 || user_id || key_id_16, 32)
```

- `base32`: the 20 bytes of `S || conf`, read as a 160-bit big-endian integer, become 32 symbols from the alphabet `23456789ABCDEFGHJKLMNPQRSTUVWXYZ`, shown as 8 groups of 4 separated by `-`. On input the text is upper-cased, spaces and `- . , ;` are ignored, and `conf` is checked.
- `user_id`: the 16 bytes of the UUID. `key_id_16` (`id_chave` in code): 16 bytes.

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

The file key is sealed to a public key of the device, which lets the server encrypt without knowing the master key. Used for imports. Code: `src/selo.ts`; independent reference: `ref:139-227`.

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

Sealing: `SealBase(pk_selo, info = "ytem/v2/selo/arquivo", aad = header[0..20), pt = file_key)`, per RFC 9180, sections 5.1 and 6.1 (`src/selo.ts:146-166`). Blocks follow section 5, with the 100-byte header in the AAD (`src/selo.ts:169-172`). An all-zero X25519 output is rejected (RFC 7748, section 6.1).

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
- Swift and Kotlin implementations of the v2 seal exist; the vectors in this repository have not been run against them (section 14).

## 10. Proposal 1.3: YTPK, YTKE and YTEC v3

Not used in production. It exists only in TypeScript (`src/kem-hibrido.ts`, `src/ytec-v3.ts`) and is disabled in the product. There is no Swift or Kotlin implementation; according to an import search of the app code, only tests and vector generators use these modules. ML-KEM comes from `@noble/post-quantum` 0.7.1 (`package.json:15`), which has no independent audit.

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

### 10.8 Undecided

HQC as a third family (`0x0101`), QR device pairing (not implemented), and re-encryption of v2 objects.

## 11. Reader validation

Every reader rejects the whole input when any check fails. The implementations in this repository return plaintext only after all tags are verified, and error messages carry only a code. A reader that releases blocks as it authenticates them (for example, for range reads) detects truncation only at the final block.

| Format | Rejects | Code |
|---|---|---|
| YTEC v1 | fewer than 80 bytes; magic; version ≠ `01`; type > `01`; log2 outside 6-26; byte 7 ≠ `00`; envelope tag; fewer than 16 bytes remaining; block tag | `ref:41-89` |
| meta v1 | fewer than 33 bytes; version ≠ `01`; tag | `ref:99-105` |
| YTMD v1 | magic; fewer than 38 bytes; version ≠ `01`; byte 5 ≠ `00`; `key_id` = 0; tag | `ref:287-300` |
| YTRK v1 | length ≠ 84; magic; version or algorithm ≠ `01`; bytes 6-7 ≠ `00`; tag | `ref:257-268` |
| YTEC v2 | magic; version ≠ `02`; fewer than 100 bytes; invalid type, reserved byte or log2; all-zero X25519 output; tag | `src/selo.ts:152-202` |
| YTPK, YTKE | magic; version ≠ `01`; byte 7 ≠ `00`; unknown scheme or `0x00F0`; length other than the exact one | `src/kem-hibrido.ts:98-111`, `src/kem-hibrido.ts:219-225` |
| YTEC v3 | magic; version ≠ `03`; invalid type, reserved byte or log2; truncated or inexact envelope; policy; commitment; tag | `src/ytec-v3.ts:35-100` |

## 12. Versioning

Every binary format starts with a 4-byte magic followed by a version byte; meta v1 and meta v2 are identified by the first byte (`01` or `02`). YTEC v1, v2 and v3 share the magic `"YTEC"` and differ in byte 4; each reader refuses the other versions with `versao`. Reserved bytes must be `00`. In proposal 1.3, the `u16(scheme)` field allows new KEMs without a new format version.

| Product version | Format or change | Status |
|---|---|---|
| 1.0, 1.1 | YTEC v1, meta v1, hash_conta, 24 words | in use |
| 1.1 | YTRK v1 | implemented (code and vectors); production activation not verified |
| 1.1 | YTEC v2, meta v2, hash_sha_conta, encrypted import | implemented; production use not verified |
| 1.1.3 | `sha256Original` in gallery metadata | app code; not verifiable from this repository |
| 1.2 | object name `o_<uuid>` | in use; `arq_` names still accepted |
| 1.2 | YTMD v1 | reading implemented; writing disabled |
| 1.3 | YTPK v1, YTKE v1, YTEC v3 | proposal; TypeScript only; disabled |

## 13. Security considerations

### 13.1 Data visible to the server

| Data | Basis |
|---|---|
| Encrypted object size and SHA-256 of the ciphertext | server behavior |
| Item count, upload dates and times | server behavior |
| Metadata blob size: exact for meta v1; a multiple of 256 bytes for YTMD | section 6 |
| `hash_conta`: content equality within the account | section 7 |
| `origem` (`galeria` or `arquivos`), link request, `formato`, `cifrado`, presence of a thumbnail | server behavior |
| For WhatsApp media: that the item belongs to a conversation, and in how many conversations the same media appears | server behavior |
| IP address and network metadata | property of the transport; not verified in code |
| SHA-256 of the original, in the name of legacy objects `arq_<SHA-256>` | server behavior |
| `pk_selo` and registration commitment | section 9.1 |
| During imports: plaintext content during the import, and the file name at the provider | section 13.2 |

For encrypted items, the server rejects name, type, mime, dates, dimensions, duration and path in the clear. The storage object name is a random `o_<uuid>`. Older objects may be named `arq_<SHA-256 of the original>`, which the server still accepts; for those, anyone who can list the storage obtains the file's SHA-256.

### 13.2 Imports

Imports from Google Photos, Dropbox and OneDrive pass through the server. The server downloads the file from the provider in the clear, generates `file_key`, seals it to `pk_selo` (section 9) and encrypts the content. To allow resuming multipart uploads, the server stores `file_key` encrypted under a key held by the server. That copy is deleted when the import completes, fails or is cancelled, and by a cleanup job after 7 days; while it exists, whoever controls the server key can decrypt the file. The providers' OAuth tokens are stored in the database, encrypted under the same server key.

With the vault disabled, the imported item is stored in the clear. When the server configuration requires the seal, the import is refused instead of being stored in the clear.

### 13.3 Data not visible to the server

Assuming the apps implement this specification:

- the master key, the 24 words and the backup key (the server stores only the YTRK wrap);
- the `file_key` of files uploaded from the device (exception: the temporary copy in section 13.2);
- for files uploaded from the device: content, name, folder, path, type, mime, capture and modification dates, dimensions, duration and the original's SHA-256 (except legacy `arq_` objects).

### 13.4 Limitations

- A compromised unlocked device or a compromised iCloud account exposes the master key.
- Losing the device, the backup key and the 24 words together: files cannot be recovered; there is no server-side recovery.
- The encrypted object size reveals the approximate original size. The access pattern (times, frequency, network) is not protected.
- Imports: the server sees the plaintext (section 13.2).
- The v2 seal does not authenticate the sender: an active server can fabricate imported items.
- Metadata can be swapped between items of the same account as long as `cab` is not checked on download.
- Stored v2 objects are vulnerable to a future quantum adversary (section 9.4).
- YTEC v1 has no key commitment (section 5).
- Transport (TLS) and long-term signatures are out of scope.
- This repository does not demonstrate that the installed apps implement this specification.

## 14. Open items and unverified statements

Known open items:

1. The `cab` check (section 6.2) on download is not implemented in the apps.
2. Android does not use Google Block Store; moving between Android devices depends on the 24 words or the backup key.
3. A database rule requires a non-null `hash_conta` for encrypted items, and format 2 stores a null `hash_conta`. The migration that relaxes this rule was not located.

Not verified:

1. Whether any released app version writes YTMD or reads and writes YTEC v2.
2. Whether the vault is enabled by default in the apps, and the production value of the setting that requires the seal for imports.
3. Whether any `formato = 2` object exists in production; this requires a query on the production database.
4. Whether the backup key (YTRK) is enabled in production.
5. Whether the master key appears in logs, traces or diagnostics; the app code was not scanned.
6. IP address and network metadata (section 13.1): a general statement, not verified in code.
7. The Swift and Kotlin implementations of the v2 seal were not reviewed line by line nor run against the vectors.
8. Whether the apps draw a thumbnail base nonce distinct from the file's base nonce (section 5).
9. The `recuperacao.conserto` vectors describe correcting one wrong symbol per group and two swapped adjacent symbols in the backup key. That behavior is not specified here nor implemented in `reference/`.

## 15. Test vectors

| File | Contents | Origin | Test |
|---|---|---|---|
| `vectors/cripto-vetores.json` | subkeys, YTEC v1 objects, meta v1, hash_conta, 24 words, backup key and YTRK (`recuperacao`), YTEC v2 (`selo`) | `reference/gerar-vetores.mjs`, `reference/gerar-vetores-selo.mjs` | `test/formato.test.mjs`, `test/selo.test.mjs` |
| `vectors/cripto-pq-vetores.json` | YTPK v1, YTKE v1, YTEC v3 | `reference/gerar-vetores-pq.mjs` | `test/pq-ytec3.test.mjs` |
| `vectors/hpke-rfc9180-vetores.json` | RFC 9180, base mode, X25519, AEAD AES-128-GCM and AES-256-GCM | cfrg/draft-irtf-cfrg-hpke repository | `test/hpke-aes128.test.mjs`, `test/selo.test.mjs` |
| `vectors/mlkem-nist-acvp-vetores.json` | ML-KEM-768 and ML-KEM-1024: keyGen, encapsulation, decapsulation, key check | NIST ACVP-Server | `test/pq-kem.test.mjs` |
| `vectors/bip39/` | BIP39 word lists in English and Portuguese | BIP39 | `test/formato.test.mjs` |

All values are hexadecimal. Inputs are fixed; no value is a secret. `test/formato.test.mjs` regenerates `cripto-vetores.json` and requires the result to be identical to the stored file.

Coverage: the tests open the vectors for YTEC v1, meta v1, hash_conta, BIP39, YTEC v2, YTPK, YTKE and YTEC v3. The YTRK vectors (`recuperacao`) are checked only through regeneration; no test opens them. YTMD v1 is implemented in `ref` but has no vectors or tests.
