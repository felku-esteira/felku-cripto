# felku-cripto

Núcleo de criptografia do Felku Cloud: a especificação dos formatos, os vetores de teste e um módulo de referência em TypeScript.

**Auditável, não auditado.** Este material existe para que qualquer pessoa possa ler, rodar e tentar quebrar. Nenhuma revisão independente foi concluída. Não use esta descrição como garantia de segurança.

**Todos os direitos reservados, leitura para auditoria.** Não há licença de uso, cópia ou redistribuição. Você pode ler e rodar os testes para fins de auditoria e para reportar achados (veja `SECURITY.md`).

## O que é

O Felku Cloud cifra arquivos e metadados no aparelho antes de subir. Aqui estão:

| Pasta | Conteúdo |
|---|---|
| `docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md` e `.en.md` | Como cada formato funciona, o que o servidor vê e o que ele não vê, e o que ainda não foi verificado |
| `MODELO-DE-AMEACA.md` | Quem consideramos adversário e o que fica fora |
| `src/` | Módulos de referência: HPKE do selo YTEC v2 (`selo.ts`), KEM híbrido X25519 + ML-KEM com YTPK e YTKE (`kem-hibrido.ts`) e YTEC v3 (`ytec-v3.ts`) |
| `reference/` | Implementação independente só com `node:crypto` (HKDF, AES-GCM em blocos, HMAC, YTEC v1 e v2) e geradores dos vetores |
| `vectors/` | Vetores de teste em JSON, incluindo os oficiais do RFC 9180 e do NIST ACVP (ML-KEM) |
| `test/` | Testes que rodam os vetores e tentam adulterar cada byte |

O código nativo do aplicativo (iOS e Android) e o do servidor **não** estão aqui. O YTEC v1 só tem implementação nativa; neste repositório ele é coberto pela referência em `node:crypto` e pelos vetores.

Os rótulos de protocolo que começam com `ytem/` são nomes antigos gravados no formato. Eles entram nas chaves derivadas; trocá-los quebraria os arquivos já gravados.

## Como conferir a promessa "a chave nunca sai do aparelho"

A promessa tem limites, descritos na seção 1 da especificação: vale para arquivos enviados do celular, não para importações de Google Fotos, Dropbox e OneDrive, em que o servidor vê o arquivo em claro durante a importação. Para o que ela cobre, o roteiro de conferência é:

1. **Leia o formato** (especificação, seções 3 a 5): a chave mestra nasce no aparelho; cada arquivo tem uma chave própria, embrulhada com uma subchave da mestra. O servidor só recebe o objeto cifrado e o embrulho.
2. **Rode os vetores** (comando abaixo). Eles provam que o formato descrito produz exatamente os bytes dos vetores, nas duas implementações (módulo e referência independente).
3. **Tente abrir sem a mestra.** Os testes de falha mostram que mestra errada, byte trocado, bloco reordenado ou truncado falham.
4. **Confira o que o servidor guarda** (seção 9 da especificação). Se encontrar algo que contradiga a lista, reporte.
5. **Observe o aplicativo**: com um proxy de rede, confira que nenhuma requisição leva a chave mestra, as 24 palavras ou a chave de um arquivo enviado do celular. Isso exige o aplicativo, que não faz parte deste repositório.

O passo 5 não pode ser verificado só com este repositório. A especificação diz isso na seção 12.

## Como rodar

Requer Node 22.18 ou mais novo (o Node roda os arquivos `.ts` direto) e dependências instaladas com `npm ci`. Os testes não usam rede. O comando é `npm test`.

Para checar que os testes mordem, altere um valor em `vectors/*.json` e rode de novo: o teste correspondente tem de falhar.

## Reportar problemas

Veja `SECURITY.md`.
