# Felku Cloud: cryptographic specification

Version of 2026-12-01.

This text describes how Felku Cloud encrypts files and metadata. Where a claim could not be confirmed in code it says "not verified" and the item goes into section 12. This repository publishes only the TypeScript core (`src/`), the independent reference (`reference/`) and the vectors (`vectors/`); the native app code (iOS and Android) and the server code are not part of it, and references to them describe behavior, without links. The Portuguese version (`ESPECIFICACAO-CRIPTOGRAFICA.pt.md`) is the reference; keep them in sync.

Abbreviations: `ref` = `reference/referencia.mjs`. A path such as `src/selo.ts` is in this repository. The protocol's domain-separation labels (literal strings, such as `"<prefix>/v1/meta"`) are part of the format and fixed: changing them would break compatibility with files already written.

## 1. One sentence, with the limits

Files from the phone and their metadata are encrypted on the device before upload, with a key the server does not receive. That does not hold for imports from Google Photos, Dropbox and OneDrive: there the server downloads the file in the clear, encrypts it, and only then stores it. The server also still sees size, dates, item count, IP address, and whether two files in the same account are identical.

For that reason this document never uses "end-to-end" on its own. When the phrase appears, it comes with these caveats.

## 2. Primitives

| Use | Algorithm | Code |
|---|---|---|
| Cipher | AES-256-GCM, 12-byte nonce, 16-byte tag | `ref:20-31` |
| Subkey derivation | HKDF-SHA256, fixed salt `ytem/cripto/v1`, 32-byte output, `info = "ytem/v1/<use>/<key_id>"` | `ref:15-17` |
| Content equality | HMAC-SHA256 with the `dedup` subkey | `ref:107` |
| Randomness | `SecRandomCopyBytes` (iOS), `SecureRandom` (Android) | app or server code, not published |

Subkey uses today: `envelope`, `meta`, `dedup`, `metadados`, plus `selo` and `ancora` for format v2 (`src/selo.ts:129,134`). Big-endian integers, UTF-8 text.

The reference tests use only `node:crypto`, written separately from the app code (`ref:3`).

## 3. The master key

- **Creation.** 32 bytes from the system secure random generator, created on the device the first time, and only if none exists.
- **iPhone storage.** Keychain, generic password, the app service, account `mestra`, synchronizable, available after first unlock. Because it is synchronizable, the key travels through iCloud Keychain. Whoever controls that iCloud account or the device has the master key.
- **Android storage.** An AES-256 Android Keystore key (not exportable) encrypts the master key, which is kept in private SharedPreferences. Android does **not** use Google Block Store today: the code only has a `TODO` for it. The Keystore key never leaves the device; changing phones on Android requires the 24 words or the backup key. The internal doc was corrected on 2026-12-01.
- **What does not happen.** The master key is not sent to the server, logs or diagnostics. Not verified by a full code scan; see section 12.
- **Single root.** All subkeys derive from it. Rotating `key_id` changes subkeys while keeping the master key. Rotating the master key itself does not exist: it would mean re-uploading everything.

## 4. How a file is encrypted: YTEC v1

The format used for everything leaving the phone. Reference: `ref:34-92`.

```
object = header (80 bytes) || block_0 || ... || block_n
block_i = ciphertext || tag (16)
```

80-byte header:

| Bytes | Field |
|---|---|
| 0-3 | `YTEC` |
| 4 | version `01` |
| 5 | type (`00` file, `01` thumbnail) |
| 6 | log2 of block size; writes 22 (4 MiB), reads 6 to 26 |
| 7 | reserved, must be `00` |
| 8-11 | `key_id` |
| 12-19 | base nonce (8 random bytes) |
| 20-31 | envelope nonce (12 random bytes) |
| 32-79 | file key encrypted (32) plus tag (16) |

- **File key:** 32 random bytes, one per file. The thumbnail uses the same one.
- **Envelope:** AES-256-GCM with the `envelope` subkey, AAD equal to header bytes 0 to 19.
- **Blocks:** the nonce of block `i` is `base nonce || u32(i)`. The AAD is the whole header plus a `final` byte, `01` only on the last block. This binds blocks to the header, prevents reordering, and makes truncation at a block boundary fail.
- **Last block:** the reader knows it is last because nothing follows it; it does not trust a stored length.
- **Original size:** not in the header; it lives in the encrypted metadata.
- **Known AES-GCM limit:** it does not guarantee that a tag opens under only one key (no key commitment). In v1 the envelope is the only link between key and blocks. The proposed v3 adds a commitment (section 8).

## 5. Metadata

Two formats exist in the code.

**Meta v1** (`ref:94-104`): `01 || key_id || nonce (12) || ciphertext || tag`. Subkey `meta`, AAD `version || key_id || "ytem/v1/meta"`. The plaintext is JSON with name, date, type, mime, width, height, duration, original size, origin and path. A fresh nonce per block.

**YTMD v1**: `YTMD || 01 || 00 || key_id || nonce (12) || ciphertext || tag`. Its own `metadados` subkey; AAD is the first 10 bytes plus the label `ytem/v1/metadados`. The JSON is padded with spaces to a multiple of 256 bytes (256 to 4096) to hide the name length. It also carries folder, modification date and `cab` (SHA-256 of the object header).

YTMD status: the app **reads** it but does **not write** it. `ESCREVER_YTMD = false`. What is written today is meta v1.

A pending issue with security impact, listed in the internal documentation: the binding between metadata and object (`cab`) exists and is tested, but is not yet checked on download. A malicious server could swap metadata between items of the same account and the app would not notice. Not verified whether it was fixed on another branch.

For encrypted items the server rejects name, type, mime, dates, dimensions, duration and path sent in the clear. The storage object name is a random `o_<uuid>`, but older objects may be named `arq_<SHA-256 of the original>`, and the server still accepts them (`RECUSAR_NOME_LEGADO = false`). For those, anyone who can list the bucket sees the file's SHA-256.

## 6. Content equality: `hash_conta`

`hash_conta = HMAC-SHA256(dedup subkey, original bytes)`, computed on the device while reading. The server stores it with a unique index `(user_id, hash_conta)`.

What it reveals: the server knows when two items in the **same account** have the same content. It does not learn the content's SHA-256, and different accounts cannot be compared (different master keys). It is not anonymous: someone watching the server sees that this person stored the same file twice.

## 7. Backup key (YTRK v1) and the 24 words

**Backup key**:
- `S` is 17 bytes from the secure generator (136 bits). The key shown to the person is `S` plus 3 check bytes (SHA-256 with prefix `ytem/rec/v1/checksum`), as 32 symbols from a 32-character alphabet, in 8 groups of 4.
- `KEK = HKDF-SHA256(S, salt "ytem/cripto/v1", info "ytem/v1/recuperacao/kek" || 00 || user_id || id_chave)`.
- The YTRK wrap is 84 bytes: `YTRK | 01 | 01 | 0000 | id_chave (16) | nonce (12) | wrapped master key (32) + tag (16)`. AAD: bytes 0 to 35 plus `user_id`.
- The server stores only the wrap and checks its format from outside. Whoever has the wrap **and** the 32-symbol key opens the master key.
- There is no slow KDF. The defense is that `S` is drawn at random, not chosen: 136 bits. A mistyped key gives no attempts against a weak password, because there is no password.
- Limit: whoever copied the old key and old wrap before a change still has the master key, because the master key does not rotate.

**24 words (BIP39):** they are the master key itself (256 bits plus 8 check bits). No derivation. Whoever has the words has everything, forever. The word lists are in `vectors/bip39/`.

## 8. Version 2 formats and the 1.3 proposal

### 8.1 YTEC v2 (exists in code; for imports)

Source: `src/selo.ts`; reference `ref:139-227`.

- 100-byte header. The file key is sealed with HPKE (RFC 9180), base mode, DHKEM(X25519, HKDF-SHA256), KDF `0x0001`, AEAD AES-256-GCM, to a public key belonging to the person's device (`src/selo.ts:10-11`).
- The X25519 pair is derived from the master key: `sk = HKDF(master, info "ytem/v1/selo/<key_id>")`; the public key is registered on the server with an HMAC commitment (`src/selo.ts:127-135`).
- The **server** seals, during import. The device opens.
- HPKE base mode does not authenticate the sender: anyone with the public key can fabricate v2 items the device will open.
- Long-term risk: X25519 is the one place where a future quantum computer would break data already stored. Existing v2 objects cannot be protected later without re-encrypting.

Native status: the iOS and Android implementations of the v2 seal exist, but the native test vectors have **never been run** on a platform test environment. The vectors are in `vectors/` for anyone who wants to run them in Swift or Kotlin. Not verified whether any build has passed them.

### 8.2 1.3 proposal: YTPK, YTKE, YTEC v3 (switched off)

**None of this is in use.** It exists only in TypeScript (`src/kem-hibrido.ts`, `src/ytec-v3.ts`), off by default in the product. There is no native Swift or Kotlin implementation, and no app code calls these modules (checked by searching imports: only tests and the vector generator use them). ML-KEM comes from `@noble/post-quantum` 0.7.1, which has no independent audit (`package.json:19-22`).

- **Hybrid KEM:** X25519 plus ML-KEM-1024 (default, scheme `0x0002`) or ML-KEM-768 (`0x0001`) (`src/kem-hibrido.ts:37-41`). The combiner is `SHA3-256(ss_PQ || ss_T || ct_PQ || ct_T || ek_PQ || ek_T || label)` (`src/kem-hibrido.ts:83-86`). It does not interoperate with CryptoKit's X-Wing, on purpose.
- **Key pair derived from the master key:** 64-byte ML-KEM seed and X25519 scalar by HKDF, with `info` per scheme and generation (`src/kem-hibrido.ts:121-131`).
- **YTPK v1:** `YTPK | 01 | scheme | 00 | key_id | ek_PQ | ek_T`.
- **YTKE v1:** envelope sealing a short secret: `YTKE | 01 | scheme | 00 | key_id | ct_PQ || ct_T | AES-256-GCM(plaintext) || tag`, with AEAD key and nonce derived by HKDF from the KEM secret.
- **YTEC v3:** 52-byte core (`YTEC | 03 | type | log2 | 00 | key_id | base nonce | commitment`), then a `u16` envelope length, the YTKE envelope and the blocks (`src/ytec-v3.ts:5-6,66-71`). The commitment is an HMAC-SHA256 computed with the file key over the label `ytem/v3/compromisso` followed by bytes 0-19, and is checked before the first block (`src/ytec-v3.ts:32,60`). The envelope is **not** in the blocks' AAD, so it can be replaced without re-encrypting the file (`src/ytec-v3.ts:106-115`).
- **Downgrade:** scheme `0x00F0` ("classical only") is recognized only to be refused (`src/kem-hibrido.ts:39`).
- **Undecided:** HQC as a third family (`0x0101` reserved, currently refused), QR device pairing (does not exist), re-encrypting existing v2 objects.

This proposal has not had external review. Open questions for reviewers are in section 12 and in `MODELO-DE-AMEACA.md`.

## 9. What the server sees

| Data | Source |
|---|---|
| Encrypted object size and SHA-256 of the ciphertext | app or server code, not published |
| Item count, upload dates and times | app or server code, not published |
| Metadata block size, in 256-byte steps (YTMD) | app or server code, not published |
| `hash_conta`: content equality inside the account | section 6 |
| `origem` (`galeria` or `arquivos`), link request, `formato`, `cifrado`, whether a thumbnail exists | app or server code, not published |
| For WhatsApp media uploads, that the item belongs to a conversation, and in how many conversations the same media appears | app or server code, not published |
| IP address and network metadata of the connection | inherent to transport; no code file supports it. Not verified |
| For older objects, the original's SHA-256 in the object name | section 5 |
| Seal public key and commitment | app or server code, not published |
| **In imports (Google Photos, Dropbox, OneDrive): the content in the clear, during the import, and the file name at the provider** | app or server code, not published |

Imports in detail: the server downloads from the provider, generates the file key, seals the header to the person's public key and encrypts. To resume a multipart upload it stores the file key **encrypted under a key held by the server itself** (column `chave_arquivo_srv`). That copy is deleted on completion, error or cancel, and by a cleanup after 7 days. While it exists, whoever controls the server key can read the file. Providers' OAuth tokens sit in the database, encrypted with that same server key.

If the person does not have the vault turned on, the item goes in the clear. With the seal required by server configuration, the import is refused instead of falling back to the clear. Not verified: the production value, or whether the vault is on by default in the app (says yes; I did not check the app code).

## 10. What the server does not see

- The master key, each file's key, and the 24 words. For files uploaded from the phone the server never receives the file key (section 4). The exception is the key held during import, described above.
- The content of files uploaded from the phone, name, folder, path, type, mime, capture and modification dates, dimensions, duration and the original's SHA-256.
- The 32-symbol backup key. The server keeps only the wrap.

## 11. What this specification does not protect

- **A compromised device.** Whoever controls the unlocked device or the iCloud account has the master key.
- **Losing the key.** Without a device, backup key and the 24 words, files cannot be opened. There is no server-side recovery.
- **File size.** The encrypted object size reveals the approximate original size.
- **Access pattern.** When, how often and from which network files are uploaded or downloaded.
- **Imports in the clear.** The part described in sections 8.1 and 9.
- **An active server fabricating imported items.** The HPKE seal does not authenticate the sender.
- **Metadata swapped between items**, until the `cab` binding is checked (section 5).
- **Copies of v2 objects.** Anyone who already copied a v2 object may attack it in the future if X25519 falls.
- **TLS.** This specification does not cover transport.
- **Signatures.** There is no long-term signature.

## 12. What changed between versions and what is still a proposal

| Version | Change | Status |
|---|---|---|
| 1.0 / 1.1 | YTEC v1, meta v1, `hash_conta`, 24 words | in use |
| 1.1 | YTRK v1 backup key (2026-11-28) | in use (code and vectors; not verified whether on in production) |
| 1.1 | YTEC v2, HPKE seal, encrypted import | code exists; native vectors never run |
| 1.2 | Opaque name `o_<uuid>` | in use in the new app; old `arq_` names still accepted |
| 1.2 | YTMD v1 | read yes, write off |
| 1.1.3 | `sha256Original` inside gallery meta | app or server code, not published |
| 1.3 | YTPK, YTKE, YTEC v3, X25519 + ML-KEM | proposal, TypeScript only, off, no native code, no external review |

### Pending and "not verified" items

1. Android without Block Store (gap L7 of the audit). The docs now say so; the feature is missing.
2. Whether any released version already writes YTMD or reads/writes YTEC v2 on devices.
3. Whether the vault is on by default in the app, and the production value of that setting.
4. Whether any `formato = 2` object exists in production (needs a read-only database query, outside the scope of the reading).
5. Whether the master key appears in any log, trace or diagnostic: I read only the documentation; a code scan is missing.
6. `cab` check on download.
7. A database rule requires non-null `hash_conta` for encrypted items; format 2 stores a null `hash_conta`. A later migration must relax this; it was not located.
8. IP and network metadata: general claim, no file.
9. The Swift and Kotlin side of the v2 seal was not read line by line for this specification.
10. The vectors and tests in this repository run with `npm test`, without network; what does not run here is the native code.

## 13. Test vectors

In `vectors/`: `cripto-vetores.json` (subkeys, objects, metadata, `hash_conta`, words, backup key, seal), `cripto-pq-vetores.json` (YTPK, YTKE, YTEC v3), `hpke-rfc9180-vetores.json` and `mlkem-nist-acvp-vetores.json`. Generators in `reference/gerar-vetores*.mjs`; tests in `test/`.
