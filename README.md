# felku-cripto

[Português](#português) · [English](#english)

---

## Português

### Visão geral

Especificação dos formatos criptográficos do Felku Cloud, vetores de teste e implementações de referência em JavaScript e TypeScript.

Arquivos e metadados são cifrados com AES-256-GCM sob chaves derivadas por HKDF-SHA256 de uma chave mestra de 32 bytes gerada no aparelho. O formato YTEC v2 sela a chave de cada arquivo com HPKE (RFC 9180). A proposta 1.3 acrescenta um KEM híbrido X25519 + ML-KEM (FIPS 203).

### Escopo

Este repositório contém a especificação, os vetores e as implementações de referência. Os aplicativos (iOS e Android) e o servidor implementam esta especificação e não fazem parte do repositório. O YTEC v1 é implementado nativamente nos aplicativos; aqui ele é verificado pela implementação em `node:crypto` e pelos vetores.

### Conteúdo do repositório

| Caminho | Conteúdo |
|---|---|
| `docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md`, `.en.md` | Especificação: formatos byte a byte, derivações, validações, versionamento, considerações de segurança |
| `MODELO-DE-AMEACA.md` | Ativos, adversários, fronteiras de confiança e itens fora de escopo |
| `src/selo.ts` | YTEC v2 (selo HPKE), sobre WebCrypto |
| `src/kem-hibrido.ts`, `src/ytec-v3.ts` | Proposta 1.3: KEM híbrido, YTPK, YTKE, YTEC v3 |
| `reference/` | Implementação independente com `node:crypto` e geradores de vetores |
| `vectors/` | Vetores em JSON, incluindo os do RFC 9180 e do NIST ACVP (ML-KEM) |
| `test/` | Testes com os vetores, casos negativos e adulteração byte a byte |

### Verificação

1. Leia a especificação e o modelo de ameaça.
2. Execute os testes: `npm ci && npm test` (Node 22.18 ou mais recente; sem acesso à rede). Para confirmar que os testes detectam erros, altere um dígito hexadecimal em `vectors/*.json`; o teste correspondente deve falhar.
3. Implemente os formatos a partir da especificação, em outra linguagem ou biblioteca, e compare com `vectors/`. Divergências devem ser relatadas conforme `SECURITY.md`.

### Modelo de segurança e limitações

- A verificação cobre o formato e o protocolo. Este repositório não demonstra que os aplicativos instalados implementam a especificação.
- A chave de cifra não sai do aparelho para arquivos enviados pelo aparelho. Importações de serviços de terceiros (Google Fotos, Dropbox, OneDrive) transitam pelo servidor e são cifradas na chegada (especificação, seção 13.2).
- O servidor observa metadados: tamanho, datas, quantidade de itens, igualdade de conteúdo dentro da conta e endereço IP (seção 13.1).
- O YTEC v3 (proposta 1.3) não está em produção. Depende de `@noble/post-quantum`, que não tem auditoria independente.
- A lista completa está nas seções 13 e 14 da especificação.

### Status de revisão

Nenhuma revisão externa da especificação ou do código foi concluída.

### Relato de vulnerabilidades

Veja `SECURITY.md`. Não abra issues públicas para falhas de segurança.

### Licença

Apache License 2.0 (`LICENSE`, `NOTICE`). A marca Felku não é licenciada: a seção 6 da Apache-2.0 não concede permissão de uso de nomes comerciais, marcas ou logotipos.

---

## English

### Overview

Specification of the Felku Cloud cryptographic formats, test vectors, and reference implementations in JavaScript and TypeScript.

Files and metadata are encrypted with AES-256-GCM under keys derived with HKDF-SHA256 from a 32-byte master key generated on the device. The YTEC v2 format seals each file key with HPKE (RFC 9180). Proposal 1.3 adds an X25519 + ML-KEM hybrid KEM (FIPS 203).

### Scope

This repository contains the specification, the vectors and the reference implementations. The apps (iOS and Android) and the server implement this specification and are not part of the repository. YTEC v1 is implemented natively in the apps; here it is verified by the `node:crypto` implementation and the vectors.

### Repository contents

| Path | Contents |
|---|---|
| `docs/ESPECIFICACAO-CRIPTOGRAFICA.en.md`, `.pt.md` | Specification: byte-level formats, derivations, validation, versioning, security considerations |
| `MODELO-DE-AMEACA.md` | Assets, adversaries, trust boundaries and out-of-scope items (Portuguese) |
| `src/selo.ts` | YTEC v2 (HPKE seal), on WebCrypto |
| `src/kem-hibrido.ts`, `src/ytec-v3.ts` | Proposal 1.3: hybrid KEM, YTPK, YTKE, YTEC v3 |
| `reference/` | Independent implementation with `node:crypto`, and vector generators |
| `vectors/` | JSON vectors, including those from RFC 9180 and NIST ACVP (ML-KEM) |
| `test/` | Tests against the vectors, negative cases and byte-by-byte tampering |

### Verification

1. Read the specification and the threat model.
2. Run the tests: `npm ci && npm test` (Node 22.18 or later; no network access). To confirm that the tests detect errors, change one hexadecimal digit in `vectors/*.json`; the corresponding test must fail.
3. Implement the formats from the specification, in another language or library, and compare against `vectors/`. Report divergences as described in `SECURITY.md`.

### Security model and limitations

- Verification covers the format and the protocol. This repository does not demonstrate that the installed apps implement the specification.
- The encryption key does not leave the device for files uploaded from the device. Imports from third-party services (Google Photos, Dropbox, OneDrive) transit the server and are encrypted on arrival (specification, section 13.2).
- The server observes metadata: size, dates, item count, content equality within the account, and IP address (section 13.1).
- YTEC v3 (proposal 1.3) is not in production. It depends on `@noble/post-quantum`, which has no independent audit.
- The full list is in sections 13 and 14 of the specification.

### Review status

No external review of the specification or the code has been completed.

### Reporting vulnerabilities

See `SECURITY.md`. Do not open public issues for security flaws.

### License

Apache License 2.0 (`LICENSE`, `NOTICE`). The Felku trademark is not licensed: section 6 of Apache-2.0 grants no permission to use trade names, trademarks or logos.
