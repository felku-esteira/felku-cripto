<p align="center">
  <img src="assets/felku-cloud.png" alt="Felku Cloud" width="96" height="96">
</p>

<h1 align="center">felku-cripto</h1>

<p align="center">
  Especificação, vetores de teste e implementação de referência da criptografia do Felku Cloud.<br>
  Specification, test vectors and reference implementation of the Felku Cloud cryptography.
</p>

<p align="center">
  <a href="LICENSE">Apache-2.0</a> · <a href="SECURITY.md">Segurança / Security</a> · <a href="docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md">Especificação</a> · <a href="docs/ESPECIFICACAO-CRIPTOGRAFICA.en.md">Specification</a>
</p>

[Português](#português) · [English](#english)

---

## Português

### Visão geral

Especificação dos formatos criptográficos do Felku Cloud, vetores de teste e implementações de referência em JavaScript e TypeScript.

Arquivos e metadados são cifrados com AES-256-GCM sob chaves derivadas por HKDF-SHA256 de uma chave mestra de 32 bytes gerada no aparelho. O formato YTEC v2 sela a chave de cada arquivo com HPKE (RFC 9180). Os formatos YTPK, YTKE e YTEC v3 definem um KEM híbrido X25519 + ML-KEM (FIPS 203).

### Escopo

Este repositório contém a especificação, os vetores e as implementações de referência. O código dos aplicativos (iOS e Android) e do servidor não faz parte do repositório; implementações são conferidas com os vetores de `vectors/`.

### Conteúdo do repositório

| Caminho | Conteúdo |
|---|---|
| `docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md`, `.en.md` | Especificação: formatos byte a byte, derivações, validações, versionamento, considerações de segurança |
| `MODELO-DE-AMEACA.md` | Ativos, adversários, fronteiras de confiança e itens fora de escopo |
| `docs/AGILIDADE-CRIPTOGRAFICA.pt.md`, `.en.md` | Agilidade criptográfica: o que é simétrico, onde há X25519 e ML-KEM, como trocar de algoritmo |
| `src/selo.ts` | YTEC v2 (selo HPKE), sobre WebCrypto |
| `src/chave-reserva.ts`, `src/metadados.ts` | Chave reserva e YTRK v1; metadados YTMD v1 |
| `src/kem-hibrido.ts`, `src/ytec-v3.ts` | KEM híbrido X25519 + ML-KEM, YTPK, YTKE, YTEC v3 |
| `reference/` | Implementação independente com `node:crypto` e geradores de vetores |
| `vectors/` | Vetores em JSON, incluindo os do RFC 9180 e do NIST ACVP (ML-KEM) |
| `test/` | Testes com os vetores, casos negativos e adulteração byte a byte |

### Verificação

1. Leia a especificação e o modelo de ameaça.
2. Execute os testes: `npm ci && npm test` (Node 22.18 ou mais recente; sem acesso à rede). Para confirmar que os testes detectam erros, altere um dígito hexadecimal em `vectors/*.json`; o teste correspondente deve falhar.
3. Implemente os formatos a partir da especificação, em outra linguagem ou biblioteca, e compare com `vectors/`. Divergências devem ser relatadas conforme `SECURITY.md`.

### Modelo de segurança

- Arquivos e metadados enviados pelo aparelho são cifrados no aparelho; a chave de cada arquivo é cifrada sob uma subchave da mestra.
- YTEC v1: gravado pelos aplicativos. YTEC v2: gravado pelo servidor de importação (selo HPKE na chegada), implementado no leitor e no servidor; importações de Google Fotos, Google Drive, Dropbox e OneDrive transitam por esse servidor (especificação, seção 13.2).
- O servidor observa tamanho, datas, quantidade de itens, igualdade de conteúdo dentro da conta e endereço IP (seção 13.1).
- O ML-KEM vem de `@noble/post-quantum` 0.7.1, versão fixada e conferida com os vetores NIST ACVP.
- Propriedades e itens fora do modelo: seções 13 e 14 da especificação e `MODELO-DE-AMEACA.md`.

### Revisão

Material aberto a revisão pública. Relatos de vulnerabilidade: `SECURITY.md`.

### Relato de vulnerabilidades

Veja `SECURITY.md`. Não abra issues públicas para falhas de segurança.

### Licença

Apache License 2.0 (`LICENSE`, `NOTICE`). A marca Felku não é licenciada: a seção 6 da Apache-2.0 não concede permissão de uso de nomes comerciais, marcas ou logotipos.

---

## English

### Overview

Specification of the Felku Cloud cryptographic formats, test vectors, and reference implementations in JavaScript and TypeScript.

Files and metadata are encrypted with AES-256-GCM under keys derived with HKDF-SHA256 from a 32-byte master key generated on the device. The YTEC v2 format seals each file key with HPKE (RFC 9180). The YTPK, YTKE and YTEC v3 formats define an X25519 + ML-KEM hybrid KEM (FIPS 203).

### Scope

This repository contains the specification, the vectors and the reference implementations. The code of the apps (iOS and Android) and of the server is not part of the repository; implementations are checked against the vectors in `vectors/`.

### Repository contents

| Path | Contents |
|---|---|
| `docs/ESPECIFICACAO-CRIPTOGRAFICA.en.md`, `.pt.md` | Specification: byte-level formats, derivations, validation, versioning, security considerations |
| `MODELO-DE-AMEACA.md` | Assets, adversaries, trust boundaries and out-of-scope items (Portuguese) |
| `docs/AGILIDADE-CRIPTOGRAFICA.en.md`, `.pt.md` | Cryptographic agility: what is symmetric, where X25519 and ML-KEM are used, how to change algorithms |
| `src/selo.ts` | YTEC v2 (HPKE seal), on WebCrypto |
| `src/chave-reserva.ts`, `src/metadados.ts` | Backup key and YTRK v1; YTMD v1 metadata |
| `src/kem-hibrido.ts`, `src/ytec-v3.ts` | X25519 + ML-KEM hybrid KEM, YTPK, YTKE, YTEC v3 |
| `reference/` | Independent implementation with `node:crypto`, and vector generators |
| `vectors/` | JSON vectors, including those from RFC 9180 and NIST ACVP (ML-KEM) |
| `test/` | Tests against the vectors, negative cases and byte-by-byte tampering |

### Verification

1. Read the specification and the threat model.
2. Run the tests: `npm ci && npm test` (Node 22.18 or later; no network access). To confirm that the tests detect errors, change one hexadecimal digit in `vectors/*.json`; the corresponding test must fail.
3. Implement the formats from the specification, in another language or library, and compare against `vectors/`. Report divergences as described in `SECURITY.md`.

### Security model

- Files and metadata uploaded from the device are encrypted on the device; each file key is encrypted under a subkey of the master key.
- YTEC v1: written by the apps. YTEC v2: written by the import server (HPKE seal on arrival), implemented in the reader and in the server; imports from Google Photos, Google Drive, Dropbox and OneDrive transit that server (specification, section 13.2).
- The server observes size, dates, item count, content equality within the account, and IP address (section 13.1).
- ML-KEM comes from `@noble/post-quantum` 0.7.1, a pinned version checked against the NIST ACVP vectors.
- Properties and out-of-model items: sections 13 and 14 of the specification and `MODELO-DE-AMEACA.md`.

### Review

Open to public review. Vulnerability reports: `SECURITY.md`.

### Reporting vulnerabilities

See `SECURITY.md`. Do not open public issues for security flaws.

### License

Apache License 2.0 (`LICENSE`, `NOTICE`). The Felku trademark is not licensed: section 6 of Apache-2.0 grants no permission to use trade names, trademarks or logos.
