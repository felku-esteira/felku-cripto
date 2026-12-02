# felku-cripto

[Português](#português) · [English](#english)

---

## Português

Especificação dos formatos de criptografia do Felku Cloud, vetores de teste e um módulo de referência em TypeScript.

**Auditável, NÃO auditado por terceiros.** Este material existe para que qualquer pessoa leia, rode e tente quebrar. Nenhuma revisão independente foi concluída.

### O que é

| Pasta | Conteúdo |
|---|---|
| `docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md` e `.en.md` | Como cada formato funciona, o que o servidor vê e não vê, e o que não foi verificado |
| `MODELO-DE-AMEACA.md` | Adversários considerados e o que fica fora |
| `src/` | Módulos de referência: selo HPKE do YTEC v2, KEM híbrido X25519 + ML-KEM (YTPK e YTKE) e YTEC v3 |
| `reference/` | Implementação independente só com `node:crypto` e geradores dos vetores |
| `vectors/` | Vetores em JSON, incluindo os oficiais do RFC 9180 e do NIST ACVP (ML-KEM) |
| `test/` | Testes que rodam os vetores e tentam adulterar cada byte |

O código do aplicativo (iOS e Android) e o do servidor não estão aqui. O YTEC v1 só tem implementação nativa; aqui ele é coberto pela referência em `node:crypto` e pelos vetores. Os rótulos `ytem/...` são nomes antigos gravados no formato; trocá-los quebraria os arquivos já gravados.

### Como auditar em 3 passos

1. **Leia a especificação** (`docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md` ou `.en.md`) e o `MODELO-DE-AMEACA.md`.
2. **Rode os testes que reproduzem os vetores**, inclusive os do RFC 9180 (AES-128 e AES-256-GCM) e os do NIST (ML-KEM-768 e 1024). Requer Node 22.18 ou mais novo e `npm ci`; o comando é `npm test`. Não usa rede. Para ver que os testes mordem, altere um dígito em `vectors/*.json`: o teste correspondente tem de falhar.
3. **Implemente por conta própria** a partir da especificação, em outra linguagem ou biblioteca, e compare com os nossos arquivos em `vectors/` e `test/`. Divergência é achado: reporte (veja `SECURITY.md`).

### Limites honestos

- Isto **prova o formato e o desenho**, não que o aplicativo instalado use só isso. Conferir o aplicativo (por exemplo, com um proxy de rede) está fora deste repositório.
- A promessa de que a chave não sai do aparelho vale para arquivos enviados do celular; importações de Google Fotos, Dropbox e OneDrive passam pelo servidor em claro (seção 1 da especificação).
- O servidor continua vendo tamanho, datas, quantidade de itens e IP. Veja a seção 9 da especificação.
- A parte pós-quântica (YTEC v3, ML-KEM) é proposta, ainda não está em uso, e usa uma biblioteca (`@noble/post-quantum`) sem auditoria independente.
- Auditável, NÃO auditado por terceiros.

### Licença

Apache License 2.0 (veja `LICENSE` e `NOTICE`). **A marca Felku, o nome e os logotipos não são licenciados**: a seção 6 da Apache-2.0 não concede permissão para usar nomes e marcas registradas.

### Segurança

Veja `SECURITY.md`.

---

## English

Specification of the Felku Cloud encryption formats, test vectors and a TypeScript reference module.

**Auditable, NOT audited by third parties.** This material exists so anyone can read, run and try to break it. No independent review has been completed.

### What it is

| Folder | Contents |
|---|---|
| `docs/ESPECIFICACAO-CRIPTOGRAFICA.en.md` (and `.pt.md`) | How each format works, what the server sees and does not see, and what was not verified |
| `MODELO-DE-AMEACA.md` | Adversaries considered and what is out of scope (Portuguese) |
| `src/` | Reference modules: HPKE seal of YTEC v2, hybrid X25519 + ML-KEM KEM (YTPK and YTKE) and YTEC v3 |
| `reference/` | Independent implementation using only `node:crypto`, and the vector generators |
| `vectors/` | JSON vectors, including the official RFC 9180 and NIST ACVP (ML-KEM) ones |
| `test/` | Tests that run the vectors and tamper with every byte |

The app code (iOS and Android) and the server code are not here. YTEC v1 only has a native implementation; here it is covered by the `node:crypto` reference and the vectors. The `ytem/...` labels are legacy names fixed in the format; renaming them would break files already written.

### How to audit in 3 steps

1. **Read the specification** (`docs/ESPECIFICACAO-CRIPTOGRAFICA.en.md`) and `MODELO-DE-AMEACA.md`.
2. **Run the tests that reproduce the vectors**, including RFC 9180 (AES-128 and AES-256-GCM) and NIST (ML-KEM-768 and 1024). Requires Node 22.18 or newer and `npm ci`; the command is `npm test`. No network. To see that the tests bite, change one digit in `vectors/*.json`: the matching test must fail.
3. **Implement it yourself** from the specification, in another language or library, and compare with our files in `vectors/` and `test/`. A divergence is a finding: report it (see `SECURITY.md`).

### Honest limits

- This **proves the format and the design**, not that the installed app uses only this. Checking the app (for example with a network proxy) is outside this repository.
- The promise that the key never leaves the device holds for files uploaded from the phone; imports from Google Photos, Dropbox and OneDrive pass through the server in the clear (section 1 of the specification).
- The server still sees size, dates, item count and IP. See section 9 of the specification.
- The post-quantum part (YTEC v3, ML-KEM) is a proposal, not in use, and relies on a library (`@noble/post-quantum`) with no independent audit.
- Auditable, NOT audited by third parties.

### License

Apache License 2.0 (see `LICENSE` and `NOTICE`). **The Felku trademark, name and logos are not licensed**: section 6 of Apache-2.0 grants no permission to use trade names or trademarks.

### Security

See `SECURITY.md`.
