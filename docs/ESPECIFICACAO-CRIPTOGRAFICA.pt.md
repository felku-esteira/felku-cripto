# Felku Cloud: especificação criptográfica

Versão de 01/12/2026.

Este texto descreve como o Felku Cloud cifra arquivos e metadados. Onde não foi possível confirmar uma afirmação no código, está escrito "não verificado" e o item entra na seção 12. Este repositório publica só o núcleo em TypeScript (`src/`), a referência independente (`reference/`) e os vetores (`vectors/`); o código nativo do aplicativo (iOS e Android) e o do servidor não fazem parte dele, e as referências a eles descrevem comportamento, sem link.

Abreviações: `ref` = `reference/referencia.mjs`. Um caminho como `src/selo.ts` é deste repositório. Os rótulos de domínio do protocolo (strings literais, como `"<prefixo>/v1/meta"`) fazem parte do formato e são fixos: mudá-los quebraria a compatibilidade com arquivos já gravados.

## 1. Em uma frase, com os limites

Os arquivos do celular e os metadados são cifrados no aparelho antes de subir, com uma chave que o servidor não recebe. Isso não vale para as importações de Google Fotos, Dropbox e OneDrive: nelas o servidor baixa o arquivo em claro, cifra e só então guarda. E o servidor continua vendo tamanho, datas, quantidade de itens, IP e se dois arquivos da mesma conta são iguais.

Por isso este documento não usa a expressão "ponta a ponta" sozinha. Quando ela aparece, vem com essas ressalvas.

## 2. Primitivas

| Uso | Algoritmo | Onde está no código |
|---|---|---|
| Cifra | AES-256-GCM, nonce de 12 bytes, tag de 16 | `AES/GCM/NoPadding` (Android), CryptoKit (iOS), `ref:20-31` |
| Derivação de subchaves | HKDF-SHA256, sal fixo `ytem/cripto/v1`, saída de 32 bytes, `info = "ytem/v1/<uso>/<key_id>"` | `ref:15-17` |
| Igualdade de conteúdo | HMAC-SHA256 com a subchave `dedup` | `ref:107` |
| Sorteio | `SecRandomCopyBytes` (iOS), `SecureRandom` (Android) | código do app ou do servidor, não publicado |

Usos de subchave que existem hoje: `envelope`, `meta`, `dedup`, `metadados`, mais `selo` e `ancora` do formato v2 (`src/selo.ts:129,134`). Inteiros em big-endian. Texto em UTF-8.

Os testes de referência usam só `node:crypto`, escritos em separado do código do app (`ref:3`).

## 3. A chave mestra

- **Como nasce.** 32 bytes do gerador seguro do sistema, criados no aparelho na primeira vez e só se ainda não existe uma.
- **Onde mora no iPhone.** Keychain, `kSecClassGenericPassword`, serviço do aplicativo, conta `mestra`, `kSecAttrSynchronizable = true`, acessível depois do primeiro desbloqueio. Por ser sincronizada, a mestra viaja pelas Chaves do iCloud. Quem controla essa conta do iCloud ou o aparelho tem a mestra.
- **Onde mora no Android.** Chave AES-256 do Android Keystore (não exportável) que cifra a mestra, gravada em SharedPreferences privadas. O Android **não** usa o Block Store do Google hoje: o código tem só um `TODO` para isso. A chave do Keystore não sai do aparelho; trocar de celular no Android exige as 24 palavras ou a chave reserva. A documentação interna foi corrigida em 01/12/2026.
- **O que não acontece.** A mestra não vai ao servidor, aos logs nem ao diagnóstico. Não verificado por varredura completa do código; ver seção 12.
- **Raiz única.** Todas as subchaves saem dela. Rotação de `key_id` muda as subchaves mantendo a mestra. Trocar a própria mestra não existe: seria reenviar tudo.

## 4. Como um arquivo é cifrado: YTEC v1

Formato em uso para tudo que sai do celular. Referência: `ref:34-92`.

```
objeto  = cabeçalho (80 bytes) || bloco_0 || ... || bloco_n
bloco_i = texto cifrado || tag (16)
```

Cabeçalho de 80 bytes:

| Bytes | Campo |
|---|---|
| 0-3 | `YTEC` |
| 4 | versão `01` |
| 5 | tipo (`00` arquivo, `01` miniatura) |
| 6 | log2 do tamanho do bloco; grava com 22 (4 MiB), lê de 6 a 26 |
| 7 | reservado, tem de ser `00` |
| 8-11 | `key_id` |
| 12-19 | nonce base (8 aleatórios) |
| 20-31 | nonce do envelope (12 aleatórios) |
| 32-79 | chave do arquivo cifrada (32) mais tag (16) |

- **Chave do arquivo:** 32 bytes aleatórios, uma por arquivo. A miniatura usa a mesma.
- **Envelope:** AES-256-GCM com a subchave `envelope`, AAD igual aos bytes 0 a 19 do cabeçalho.
- **Blocos:** nonce do bloco `i` é `nonce base || u32(i)`. AAD é o cabeçalho inteiro mais um byte `final`, `01` só no último bloco. Isso amarra os blocos ao cabeçalho, impede reordenar e faz o corte na fronteira de um bloco falhar.
- **Último bloco:** o leitor sabe que é o último porque não há bytes depois dele; não confia em tamanho gravado.
- **Tamanho original:** não está no cabeçalho; vai nos metadados cifrados.
- **Limite conhecido do AES-GCM:** ele não garante que uma tag só abre com uma chave (falta de *key commitment*). No v1 o envelope é a única amarra entre chave e blocos. O v3 proposto acrescenta um compromisso (seção 8).

## 5. Metadados

Dois formatos existem no código.

**Meta v1** (`ref:94-104`): `01 || key_id || nonce (12) || cifrado || tag`. Subchave `meta`, AAD `versão || key_id || "ytem/v1/meta"`. O texto claro é um JSON com nome, data, tipo, mime, largura, altura, duração, tamanho original, origem e caminho. O nonce é novo a cada bloco.

**YTMD v1**: `YTMD || 01 || 00 || key_id || nonce (12) || cifrado || tag`. Subchave própria `metadados`, AAD com os 10 primeiros bytes e o rótulo `ytem/v1/metadados`. O JSON é preenchido com espaços até múltiplo de 256 bytes (de 256 a 4096) para esconder o tamanho do nome. Leva também pasta, data de modificação e `cab` (SHA-256 do cabeçalho do objeto).

Estado do YTMD: o app **lê**, mas **não escreve**. `ESCREVER_YTMD = false`. Hoje o que se grava é a meta v1.

Pendência que afeta a segurança, listada na documentação interna: a amarra entre a meta e o objeto (`cab`) existe e tem teste, mas ainda não é conferida no download. Um servidor mal-intencionado poderia trocar metas entre itens da mesma conta e o app não perceberia. Não verificado se já foi corrigida em outro ramo.

Nos itens cifrados o servidor recusa nome, tipo, mime, datas, dimensões, duração e caminho em claro. O nome do objeto no armazenamento é `o_<uuid>` aleatório, mas objetos antigos podem ter o nome `arq_<SHA-256 do original>`, e o servidor ainda os aceita (`RECUSAR_NOME_LEGADO = false`). Para esses, quem vê o bucket vê o SHA-256 do arquivo.

## 6. Igualdade de conteúdo: `hash_conta`

`hash_conta = HMAC-SHA256(subchave dedup, bytes do original)`, calculado no aparelho durante a leitura. O servidor guarda o valor e usa um índice único `(user_id, hash_conta)`.

O que isso revela: o servidor sabe quando dois itens da **mesma conta** têm o mesmo conteúdo. Não sabe o SHA-256 do conteúdo, e contas diferentes não se comparam (mestras diferentes). Não é anônimo: quem observa o servidor vê que esta pessoa guardou o mesmo arquivo duas vezes.

## 7. Chave reserva (YTRK v1) e as 24 palavras

**Chave reserva**:
- `S` são 17 bytes do gerador seguro (136 bits). A chave que a pessoa vê é `S` mais 3 bytes de conferência (SHA-256 com prefixo `ytem/rec/v1/checksum`), em 32 símbolos de um alfabeto de 32 caracteres, em 8 grupos de 4.
- `KEK = HKDF-SHA256(S, sal "ytem/cripto/v1", info "ytem/v1/recuperacao/kek" || 00 || user_id || id_chave)`.
- O embrulho YTRK tem 84 bytes: `YTRK | 01 | 01 | 0000 | id_chave (16) | nonce (12) | mestra cifrada (32) + tag (16)`. AAD: bytes 0 a 35 mais `user_id`.
- O servidor guarda só o embrulho e confere o formato por fora. Quem tem o embrulho **e** a chave de 32 símbolos abre a mestra.
- Não há KDF lento. A defesa é que `S` é sorteado, não escolhido: 136 bits. Quem digita a chave errada não ganha tentativas contra uma senha fraca, porque não existe senha.
- Limite: quem copiou a chave antiga e o embrulho antigo antes de uma troca continua com a mestra, porque a mestra não gira.

**24 palavras (BIP39):** são a própria mestra (256 bits mais 8 de conferência). Não há derivação. Quem tem as palavras tem tudo, para sempre. As listas de palavras estão em `vectors/bip39/`.

## 8. Formatos da versão 2 e da proposta 1.3

### 8.1 YTEC v2 (existe no código; para importações)

Fonte: `src/selo.ts`; referência `ref:139-227`.

- Cabeçalho de 100 bytes. A chave do arquivo é selada com HPKE (RFC 9180), modo base, DHKEM(X25519, HKDF-SHA256), KDF `0x0001`, AEAD AES-256-GCM, para uma chave pública do aparelho da pessoa (`src/selo.ts:10-11`).
- O par X25519 é derivado da mestra: `sk = HKDF(mestra, info "ytem/v1/selo/<key_id>")`; a pública é registrada no servidor com um compromisso HMAC (`src/selo.ts:127-135`).
- Quem sela é o **servidor**, durante a importação. Quem abre é o aparelho.
- Modo base do HPKE não autentica quem mandou: quem tem a pública fabrica itens v2 que o aparelho abre.
- Risco de longo prazo: o X25519 é o único ponto onde um computador quântico futuro quebraria o que já foi gravado. Os objetos v2 já gravados não dá para proteger depois sem recifrar.

Estado nativo: as implementações de iOS e Android do selo v2 existem, mas os vetores nativos **nunca rodaram** em ambiente de teste de plataforma. Os vetores estão em `vectors/` para quem quiser rodá-los em Swift ou Kotlin. Não verificado se algum build já passou por eles.

### 8.2 Proposta 1.3: YTPK, YTKE, YTEC v3 (desligada)

**Nada disto está em uso.** Existe só em TypeScript (`src/kem-hibrido.ts`, `src/ytec-v3.ts`), desligada por padrão no produto. Não há implementação nativa em Swift ou Kotlin, e nenhum código do app chama esses módulos (conferido por busca de importações: só testes e o gerador de vetores usam os módulos). Os componentes de ML-KEM vêm de `@noble/post-quantum` 0.7.1, que não tem auditoria independente (`package.json:19-22`).

- **KEM híbrido:** X25519 mais ML-KEM-1024 (padrão, esquema `0x0002`) ou ML-KEM-768 (`0x0001`) (`src/kem-hibrido.ts:37-41`). O combinador é `SHA3-256(ss_PQ || ss_T || ct_PQ || ct_T || ek_PQ || ek_T || rótulo)` (`src/kem-hibrido.ts:83-86`). Não interopera com o X-Wing do CryptoKit, de propósito.
- **Par derivado da mestra:** semente ML-KEM de 64 bytes e escalar X25519 por HKDF, com `info` por esquema e geração (`src/kem-hibrido.ts:121-131`).
- **YTPK v1:** `YTPK | 01 | esquema | 00 | key_id | ek_PQ | ek_T`.
- **YTKE v1:** envelope que sela um segredo curto: `YTKE | 01 | esquema | 00 | key_id | ct_PQ || ct_T | AES-256-GCM(claro) || tag`, com chave e nonce do AEAD derivados por HKDF do segredo do KEM.
- **YTEC v3:** núcleo de 52 bytes (`YTEC | 03 | tipo | log2 | 00 | key_id | nonce base | compromisso`), depois `u16` com o tamanho do envelope, o envelope YTKE e os blocos (`src/ytec-v3.ts:5-6,66-71`). O compromisso é `HMAC-SHA256(chave do arquivo, "ytem/v3/compromisso" || bytes 0-19)` e é conferido antes do primeiro bloco (`src/ytec-v3.ts:32,60`). O envelope **não** entra na AAD dos blocos, para poder ser trocado sem recifrar o arquivo (`src/ytec-v3.ts:106-115`).
- **Rebaixamento:** o esquema `0x00F0` ("só clássico") é reconhecido apenas para recusar (`src/kem-hibrido.ts:39`).
- **Não decidido:** HQC como terceira família (`0x0101` reservado, hoje recusado), pareamento por QR (não existe), recifrar os objetos v2.

Esta proposta ainda não passou por revisão externa. As perguntas abertas para revisores estão na seção 12 e no `MODELO-DE-AMEACA.md`.

## 9. O que o servidor vê

| Dado | Fonte |
|---|---|
| Tamanho do objeto cifrado e SHA-256 do cifrado | código do app ou do servidor, não publicado |
| Quantidade de itens, datas e horas de envio | código do app ou do servidor, não publicado |
| Tamanho do bloco de metadados, em degraus de 256 bytes (YTMD) | código do app ou do servidor, não publicado |
| `hash_conta`: igualdade de conteúdo dentro da conta | seção 6 |
| `origem` (`galeria` ou `arquivos`), pedido de vínculo, `formato`, `cifrado`, se há miniatura | código do app ou do servidor, não publicado |
| Nos envios de mídia do WhatsApp, que o item é peça de uma conversa, e em quantas conversas a mesma mídia aparece | código do app ou do servidor, não publicado |
| IP e metadados de rede da conexão | inerente ao transporte; sem arquivo de código que o sustente. Não verificado |
| Para objetos antigos, o SHA-256 do original no nome do objeto | seção 5 |
| Chave pública de selo e compromisso | código do app ou do servidor, não publicado |
| **Nas importações (Google Fotos, Dropbox, OneDrive): o conteúdo em claro, durante a importação, e o nome do arquivo no provedor** | código do app ou do servidor, não publicado |

Sobre as importações, em detalhe: o servidor baixa do provedor, gera a chave do arquivo, sela o cabeçalho para a pública da pessoa e cifra. Para poder retomar um envio em partes, ele guarda a chave do arquivo **cifrada com uma chave do próprio servidor** (coluna `chave_arquivo_srv`). Essa cópia é apagada ao concluir, errar ou cancelar, e por uma faxina após 7 dias. Enquanto existe, quem controla a chave do servidor lê o arquivo. Os tokens OAuth dos provedores ficam no banco, cifrados com essa mesma chave do servidor.

Se a pessoa não tiver o cofre ligado, o item entra em claro. Com o selo exigido por configuração do servidor, a importação é recusada em vez de cair para claro. Não verificado qual é o valor em produção, nem se o cofre vem ligado por padrão no app (diz que sim; não conferi o código do app).

## 10. O que o servidor não vê

- A chave mestra, a chave de cada arquivo e as 24 palavras. Nos arquivos enviados pelo celular, o servidor nunca recebe a chave do arquivo (seção 4). A exceção é a chave guardada durante a importação, descrita acima.
- O conteúdo dos arquivos enviados pelo celular, nome, pasta, caminho, tipo, mime, datas de captura e de modificação, dimensões, duração e SHA-256 do original.
- A chave reserva de 32 símbolos. O servidor guarda só o embrulho.

## 11. O que esta especificação não protege

- **Aparelho comprometido.** Quem controla o aparelho desbloqueado ou tem a conta do iCloud tem a mestra.
- **Perda da chave.** Sem aparelho, sem chave reserva e sem as 24 palavras, os arquivos não abrem. Não existe recuperação pelo servidor.
- **Tamanho do arquivo.** O tamanho do objeto cifrado revela o tamanho aproximado do original.
- **Padrão de acesso.** Quando, com que frequência e de qual rede os arquivos são enviados ou baixados.
- **Quem importa em claro.** O trecho de importação das seções 8.1 e 9.
- **Servidor ativo que fabrica itens importados.** O selo HPKE não autentica o remetente.
- **Adulteração de metadados entre itens**, enquanto a amarra `cab` não for conferida (seção 5).
- **Cópias de objetos v2.** Quem já copiou um objeto v2 pode atacá-lo no futuro se o X25519 cair.
- **TLS.** Esta especificação não cobre o transporte.
- **Assinaturas.** Não há assinatura de longa duração.

## 12. O que mudou entre versões e o que ainda é proposta

| Versão | Mudança | Estado |
|---|---|---|
| 1.0 / 1.1 | YTEC v1, meta v1, `hash_conta`, 24 palavras | em uso |
| 1.1 | Chave reserva YTRK v1 (28/11/2026) | em uso (código e vetores; não verificado se está ligada em produção) |
| 1.1 | YTEC v2, selo HPKE, importação cifrada | código existe; vetores nativos nunca rodaram |
| 1.2 | Nome opaco `o_<uuid>` | em uso no app novo; nomes `arq_` antigos ainda aceitos |
| 1.2 | YTMD v1 | leitura sim, escrita desligada |
| 1.1.3 | `sha256Original` dentro da meta da galeria | código do app ou do servidor, não publicado |
| 1.3 | YTPK, YTKE, YTEC v3, X25519 + ML-KEM | proposta, só em TypeScript, desligada, sem nativo, sem revisão externa |

### Pendências e itens "não verificados"

1. Android sem Block Store (lacuna L7 da auditoria). A documentação já diz isso; falta o recurso.
2. Se alguma versão publicada já grava YTMD ou lê/escreve YTEC v2 nos aparelhos.
3. Se o cofre vem ligado por padrão no app, e o valor dessa configuração em produção.
4. Se existe algum objeto `formato = 2` em produção (só leitura de banco, fora do escopo da leitura).
5. Se a mestra aparece em algum log, rastro ou diagnóstico: só li a documentação; falta varredura do código.
6. Conferência de `cab` no download.
7. Uma regra do banco exige `hash_conta` não nulo para itens cifrados; o formato 2 grava `hash_conta` nulo. Uma migração posterior deve relaxar a regra; não foi localizada.
8. IP e metadados de rede: afirmação geral, sem arquivo.
9. O lado Swift e Kotlin do selo v2 não foi lido linha a linha para esta especificação.
10. Os vetores e testes deste repositório rodam com `npm test`, sem rede; o que não roda aqui é o código nativo.

## 13. Vetores de teste

Em `vectors/`: `cripto-vetores.json` (subchaves, objetos, metadados, `hash_conta`, palavras, chave reserva, selo), `cripto-pq-vetores.json` (YTPK, YTKE, YTEC v3), `hpke-rfc9180-vetores.json` e `mlkem-nist-acvp-vetores.json`. Geradores em `reference/gerar-vetores*.mjs`; testes em `test/`.
