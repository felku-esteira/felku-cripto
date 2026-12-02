# felku-cripto

[Português](#português) · [English](#english)

---

## Português

Especificação dos formatos de criptografia do Felku Cloud, vetores de teste e um módulo de referência em TypeScript.

**Status de revisão:** material aberto para auditoria; nenhuma revisão independente foi concluída. Convidamos a comunidade técnica a ler a especificação, reproduzir os vetores e reportar achados.

### O que é

| Pasta | Conteúdo |
|---|---|
| `docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md` e `.en.md` | Como cada formato funciona, o que o servidor vê e não vê, e o que não foi verificado |
| `MODELO-DE-AMEACA.md` | Adversários considerados e o que fica fora |
| `src/` | Módulos de referência: selo HPKE do YTEC v2, KEM híbrido X25519 + ML-KEM (YTPK e YTKE) e YTEC v3 |
| `reference/` | Implementação independente só com `node:crypto` e geradores dos vetores |
| `vectors/` | Vetores em JSON, incluindo os oficiais do RFC 9180 e do NIST ACVP (ML-KEM) |
| `test/` | Testes que rodam os vetores e tentam adulterar cada byte |

**Escopo.** Este repositório publica a especificação e os artefatos de verificação do formato de criptografia. Os aplicativos (iOS e Android) e o servidor são produtos proprietários que implementam esta especificação e ficam fora do escopo desta publicação. O YTEC v1 é implementado nativamente nos aplicativos; aqui ele é verificado pela implementação independente em `node:crypto` e pelos vetores. Os identificadores `ytem/...` são rótulos de domínio do protocolo, fixados por compatibilidade com dados já gravados.

### Como auditar em 3 passos

1. **Leia a especificação** (`docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md` ou `.en.md`) e o `MODELO-DE-AMEACA.md`.
2. **Rode os testes que reproduzem os vetores**, inclusive os do RFC 9180 (AES-128 e AES-256-GCM) e os do NIST (ML-KEM-768 e 1024). Requer Node 22.18 ou mais novo e `npm ci`; o comando é `npm test`. Não usa rede. Para ver que os testes mordem, altere um dígito em `vectors/*.json`: o teste correspondente tem de falhar.
3. **Implemente por conta própria** a partir da especificação, em outra linguagem ou biblioteca, e compare com os nossos arquivos em `vectors/` e `test/`. Divergência é achado: reporte (veja `SECURITY.md`).

### Garantias e limitações

- A verificação cobre **o formato e o desenho do protocolo**. A conformidade do aplicativo instalado com esta especificação não é demonstrada por este repositório e pode ser observada de forma independente (por exemplo, inspecionando o tráfego de rede).
- A garantia de que a chave de cifra não deixa o aparelho vale para arquivos enviados do celular. Importações a partir de serviços de terceiros (Google Fotos, Dropbox, OneDrive) transitam pelo servidor, onde são cifradas no momento da chegada (seção 1 da especificação).
- Metadados observáveis pelo servidor: tamanho, datas, quantidade de itens e endereço IP (seção 9 da especificação).
- O YTEC v3 (ML-KEM, pós-quântico) é uma proposta ainda não em produção e depende de uma biblioteca (`@noble/post-quantum`) sem auditoria independente.
- Status de revisão: auditável; sem revisão independente concluída.

### Licença

Apache License 2.0 (veja `LICENSE` e `NOTICE`). **A marca Felku, o nome e os logotipos não são licenciados**: a seção 6 da Apache-2.0 não concede permissão para usar nomes e marcas registradas.

### Segurança

Veja `SECURITY.md`.

---

## English

Specification of the Felku Cloud encryption formats, test vectors and a TypeScript reference module.

**Review status:** material open for audit; no independent review has been completed. We invite the technical community to read the specification, reproduce the vectors and report findings.

### What it is

| Folder | Contents |
|---|---|
| `docs/ESPECIFICACAO-CRIPTOGRAFICA.en.md` (and `.pt.md`) | How each format works, what the server sees and does not see, and what was not verified |
| `MODELO-DE-AMEACA.md` | Adversaries considered and what is out of scope (Portuguese) |
| `src/` | Reference modules: HPKE seal of YTEC v2, hybrid X25519 + ML-KEM KEM (YTPK and YTKE) and YTEC v3 |
| `reference/` | Independent implementation using only `node:crypto`, and the vector generators |
| `vectors/` | JSON vectors, including the official RFC 9180 and NIST ACVP (ML-KEM) ones |
| `test/` | Tests that run the vectors and tamper with every byte |

**Scope.** This repository publishes the specification and the verification artifacts of the encryption format. The apps (iOS and Android) and the server are proprietary products that implement this specification and are outside the scope of this publication. YTEC v1 is implemented natively in the apps; here it is verified by the independent `node:crypto` implementation and the vectors. The `ytem/...` identifiers are protocol domain-separation labels, fixed for compatibility with data already written.

### How to audit in 3 steps

1. **Read the specification** (`docs/ESPECIFICACAO-CRIPTOGRAFICA.en.md`) and `MODELO-DE-AMEACA.md`.
2. **Run the tests that reproduce the vectors**, including RFC 9180 (AES-128 and AES-256-GCM) and NIST (ML-KEM-768 and 1024). Requires Node 22.18 or newer and `npm ci`; the command is `npm test`. No network. To see that the tests bite, change one digit in `vectors/*.json`: the matching test must fail.
3. **Implement it yourself** from the specification, in another language or library, and compare with our files in `vectors/` and `test/`. A divergence is a finding: report it (see `SECURITY.md`).

### Guarantees and limitations

- Verification covers **the protocol format and design**. Conformance of the installed app to this specification is not demonstrated by this repository and can be observed independently (for example, by inspecting network traffic).
- The guarantee that the encryption key does not leave the device holds for files uploaded from the phone. Imports from third-party services (Google Photos, Dropbox, OneDrive) transit the server, where they are encrypted on arrival (section 1 of the specification).
- Metadata observable by the server: size, dates, item count and IP address (section 9 of the specification).
- YTEC v3 (ML-KEM, post-quantum) is a proposal not yet in production and relies on a library (`@noble/post-quantum`) with no independent audit.
- Review status: auditable; no independent review completed.

### License

Apache License 2.0 (see `LICENSE` and `NOTICE`). **The Felku trademark, name and logos are not licensed**: section 6 of Apache-2.0 grants no permission to use trade names or trademarks.

### Security

See `SECURITY.md`.
