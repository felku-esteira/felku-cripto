# Felku Cloud: especificação criptográfica

Revisão de 2026-12-29. A versão em inglês (`ESPECIFICACAO-CRIPTOGRAFICA.en.md`) é uma tradução; em caso de divergência, vale esta.

## 1. Escopo

Este documento especifica os formatos usados pelo Felku Cloud para cifrar arquivos, miniaturas e metadados, a derivação de chaves e os formatos de recuperação:

- YTEC v1 (arquivos e miniaturas enviados pelo aparelho), YTMD v1 e meta v1 (metadados), hash_conta, BIP39 e YTRK v1 (recuperação);
- YTEC v2, com a chave do arquivo selada por HPKE, gravado pelo servidor de importação;
- YTPK v1, YTKE v1 e YTEC v3, com KEM híbrido X25519 + ML-KEM (seção 10).

Fora do escopo: transporte (TLS) e autenticação de conta. O código dos aplicativos (iOS e Android) e do servidor não faz parte deste repositório; o comportamento deles descrito aqui está indicado como tal, e a seção 14 resume as premissas de operação.

Implementações neste repositório:

| Arquivo | Conteúdo | Dependências |
|---|---|---|
| `reference/referencia.mjs` (abreviado `ref`) | YTEC v1, meta v1, hash_conta, BIP39, YTRK v1, YTMD v1, YTEC v2 | apenas `node:crypto` |
| `src/selo.ts` | YTEC v2 | apenas WebCrypto |
| `src/chave-reserva.ts`, `src/metadados.ts` | YTRK v1 e leitura da chave reserva, YTMD v1 | apenas WebCrypto |
| `src/kem-hibrido.ts`, `src/ytec-v3.ts` | YTPK v1, YTKE v1, YTEC v3 | `@noble/*` |

Referências no formato `arquivo:linha` apontam para arquivos deste repositório.

## 2. Notação

- `a || b`: concatenação de bytes. Em tabelas de layout, `a | b` lista campos consecutivos.
- `u16(n)`, `u32(n)`: inteiro sem sinal, big-endian, de 2 e 4 bytes.
- `pref(x) = u16(len(x)) || x`.
- `x[a..b)`: bytes de `x` com índice de `a` a `b - 1`. "Bytes a-b" em tabelas inclui as duas extremidades.
- Literais entre aspas (`"YTEC"`, `"ytem/v1/meta"`) representam seus bytes em UTF-8. Valores hexadecimais aparecem como `01` ou `0x0002`.
- `HKDF(ikm, sal, info, L)`: HKDF-SHA256 (RFC 5869), extração e expansão.
- `HMAC(k, m)`: HMAC-SHA256 (RFC 2104).
- `AEAD(k, n, aad, m)`: AES-256-GCM (NIST SP 800-38D) com nonce de 12 bytes; a saída é `texto cifrado || tag`, com tag de 16 bytes.
- `mestra`: chave mestra de 32 bytes (seção 4).
- `key_id`: geração das subchaves. Em formatos binários, `u32(key_id)`; em rótulos de texto, decimal.
- `user_id`: identificador da conta (UUID). A codificação varia por formato e é indicada em cada uso.

Os rótulos de separação de domínio (por exemplo `"ytem/v1/meta"`) fazem parte do formato. Alterar um rótulo torna ilegíveis os dados já gravados; por isso são fixos.

## 3. Primitivas

| Função | Algoritmo | Norma | Código |
|---|---|---|---|
| AEAD | AES-256-GCM, nonce de 12 bytes, tag de 16 bytes | NIST SP 800-38D | `ref:20-32` |
| KDF | HKDF-SHA256 | RFC 5869 | `ref:15-17` |
| MAC | HMAC-SHA256 | RFC 2104 | `ref:107` |
| Hash | SHA-256; SHA3-256 (seção 10) | FIPS 180-4; FIPS 202 | |
| Acordo de chaves | X25519 | RFC 7748 | `ref:154-155` |
| Selo (v2) | HPKE, modo base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM | RFC 9180 | `src/selo.ts:78-124` |
| KEM (seção 10) | ML-KEM-768, ML-KEM-1024 | NIST FIPS 203 | `src/kem-hibrido.ts:48-51` |
| Aleatoriedade | `SecRandomCopyBytes` (iOS), `SecureRandom` (Android), `crypto.getRandomValues` (`src/`) | | código dos aplicativos não publicado |

## 4. Chave mestra e subchaves

### 4.1 Geração e armazenamento

Comportamento dos aplicativos.

- 32 bytes do gerador aleatório do sistema (`SecRandomCopyBytes` no iOS, `SecureRandom` no Android), gerados no aparelho no primeiro uso quando não há mestra armazenada.
- iOS: Keychain, `kSecClassGenericPassword`, conta `mestra`, `kSecAttrSynchronizable = true`, `kSecAttrAccessibleAfterFirstUnlock`. A mestra é sincronizada pelas Chaves do iCloud; quem controla a conta iCloud ou o aparelho desbloqueado obtém a mestra.
- Android: a mestra é cifrada por uma chave AES-256 não exportável do Android Keystore e gravada em SharedPreferences privadas. Uma cópia é gravada no Google Block Store, no embrulho YTBS v1 (seção 4.3).
- Nenhum formato desta especificação transporta a mestra em claro. O servidor recebe apenas o embrulho YTRK (seção 8.2).
- A mestra não é rotacionada. Um novo `key_id` gera novas subchaves a partir da mesma mestra.

### 4.2 Derivação de subchaves

```
subchave(uso, key_id) = HKDF(mestra, "ytem/cripto/v1", "ytem/v1/" || uso || "/" || decimal(key_id), 32)
```

Código: `ref:15-17`; `src/selo.ts:55-59` (equivalente, com um único bloco de expansão).

| `uso` | Emprego | Seção |
|---|---|---|
| `envelope` | cifra a chave do arquivo no YTEC v1 | 5 |
| `meta` | meta v1 | 6.1 |
| `metadados` | YTMD v1 | 6.2 |
| `dedup` | hash_conta e hash_sha_conta | 7 |
| `selo` | escalar X25519 do par de selo v2 | 9.1 |
| `ancora` | chave do compromisso de registro (v2 e YTPK) | 9.1, 10.5 |

As demais derivações que usam o sal `"ytem/cripto/v1"` têm rótulos com prefixos distintos (seções 4.3, 8.2 e 10.2).

### 4.3 YTBS v1 (cópia da mestra no Google Block Store, Android)

| Bytes | Campo |
|---|---|
| 0-3 | `"YTBS"` |
| 4 | versão, `01` |
| 5 | reservado, `00` |
| 6-17 | nonce (12) |
| 18-65 | `AEAD(k_bs, nonce, ytbs[0..6), mestra)`: 32 + 16 |

`k_bs = HKDF(ikm = "ytem/blockstore/v1", "ytem/cripto/v1", "", 32)`. A chave deriva de um rótulo público: o YTBS fornece identificação de versão e verificação de integridade, e a confidencialidade da cópia vem do Block Store. O aplicativo habilita a cópia na nuvem do Block Store somente quando `isEndToEndEncryptionAvailable()` retorna verdadeiro (Android 9 ou posterior, com bloqueio de tela); nos demais casos, a cópia serve apenas à transferência direta entre aparelhos.

A cópia no Block Store não é apagada quando a conta é excluída.

## 5. YTEC v1

Formato dos arquivos e miniaturas enviados pelo aparelho. Código: `ref:35-92`.

```
objeto  = cabeçalho (80) || bloco_0 || ... || bloco_(n-1)
bloco_i = AEAD(chave_arquivo, nonce_i, aad_i, claro_i)
```

Cabeçalho:

| Bytes | Campo |
|---|---|
| 0-3 | `"YTEC"` |
| 4 | versão, `01` |
| 5 | tipo: `00` arquivo, `01` miniatura |
| 6 | log2 do tamanho do bloco |
| 7 | reservado, `00` |
| 8-11 | `u32(key_id)` |
| 12-19 | nonce base (8 bytes aleatórios) |
| 20-31 | nonce do envelope (12 bytes aleatórios) |
| 32-79 | envelope: chave do arquivo cifrada (32) e tag (16) |

Construção:

1. `chave_arquivo`: 32 bytes aleatórios por arquivo. A miniatura usa a mesma `chave_arquivo` em um objeto próprio, com cabeçalho próprio. Cada cabeçalho, inclusive o da miniatura, recebe nonce base e nonce do envelope sorteados no momento da escrita, de modo que os pares (chave, nonce) do arquivo e da miniatura são distintos.
2. Envelope: `AEAD(subchave("envelope", key_id), nonce_envelope, cabeçalho[0..20), chave_arquivo)`.
3. `nonce_i = nonce_base || u32(i)`.
4. `aad_i = cabeçalho (80 bytes) || final`, com `final = 01` no último bloco e `00` nos demais.
5. `claro_i` são fatias consecutivas de `2^log2` bytes. O último bloco tem de 1 a `2^log2` bytes; um arquivo vazio produz um único bloco com 0 bytes de claro.
6. Tamanho do objeto: `80 + n × 16 + len(claro)`, com `n = max(1, ceil(len(claro) / 2^log2))`.

Escritores usam `log2 = 22` (blocos de 4 MiB). Leitores aceitam de 6 a 26.

Leitura (`ref:73-89`): o tamanho do claro não é gravado. Um bloco é o final quando restam no máximo `2^log2 + 16` bytes; caso contrário, o leitor consome `2^log2 + 16` bytes. Consequências:

- todo o cabeçalho é autenticado na AAD de cada bloco;
- blocos reordenados ou repetidos falham, porque o índice entra no nonce;
- truncamento na fronteira de bloco falha, porque o bloco lido como final foi cifrado com `final = 00`.

O tamanho original do arquivo está nos metadados cifrados, não no cabeçalho. O contador de bloco é `u32`; objetos com mais de 2^32 blocos não são representáveis.

O AES-GCM não oferece compromisso de chave: uma tag não identifica uma única chave. O YTEC v1 não acrescenta compromisso. O YTEC v3 acrescenta (seção 10.6).

## 6. Metadados

### 6.1 Meta v1

Formato anterior ao YTMD, mantido para leitura. Código: `ref:94-105`.

```
pre  = 01 || u32(key_id)
blob = pre || nonce (12) || AEAD(subchave("meta", key_id), nonce, pre || "ytem/v1/meta", json)
```

O claro é um JSON em UTF-8 com nome, data, tipo, mime, largura, altura, duração, tamanho original, origem e caminho. O nonce tem 12 bytes aleatórios por cifragem. Como todas as metas de um `key_id` usam a mesma subchave com nonce aleatório de 96 bits, aplica-se o limite de 2^32 cifragens por chave da NIST SP 800-38D, seção 8.3. Não há preenchimento: o tamanho do blob revela o tamanho do JSON.

### 6.2 YTMD v1

Formato gravado pelos aplicativos para os metadados de itens cifrados. Código: `ref:292-320`; `src/metadados.ts`.

| Bytes | Campo |
|---|---|
| 0-3 | `"YTMD"` |
| 4 | versão, `01` |
| 5 | reservado, `00` |
| 6-9 | `u32(key_id)`, `key_id ≥ 1` |
| 10-21 | nonce (12) |
| 22- | `AEAD(subchave("metadados", key_id), nonce, blob[0..10) || "ytem/v1/metadados", json_preenchido)` |

O JSON é preenchido com espaços (`0x20`) até o próximo múltiplo de 256 bytes; o tamanho do claro fica entre 256 e 4096 bytes. Além dos campos da meta v1, o JSON inclui pasta, data de modificação e `cab`, o SHA-256 do cabeçalho YTEC do objeto (80 ou 100 bytes). No download, o aplicativo compara `cab` com o SHA-256 do cabeçalho recebido e recusa o arquivo quando os valores diferem; metadados sem `cab` (meta v1) são aceitos.

## 7. Igualdade de conteúdo

```
hash_conta     = HMAC(subchave("dedup", key_id), claro_original)                              (ref:107)
hash_sha_conta = HMAC(subchave("dedup", key_id), "ytem/v2/hc" || SHA-256(claro_original))     (ref:227)
```

Ambos são calculados no aparelho. O servidor mantém um índice único `(user_id, hash_conta)`. O valor revela ao servidor quando dois itens da mesma conta e do mesmo `key_id` têm conteúdo idêntico. Não revela o SHA-256 do conteúdo, e valores de contas diferentes não são comparáveis, porque as mestras diferem.

## 8. Recuperação

### 8.1 24 palavras (BIP39)

A entropia BIP39 é a própria mestra: 256 bits mais 8 bits de checksum (primeiro byte de `SHA-256(mestra)`), em 24 palavras de 11 bits. Não há derivação nem senha BIP39; as palavras são uma codificação da mestra. Listas em inglês e português em `vectors/bip39/`. A leitura ignora acentos e maiúsculas. Código: `ref:111-135`.

### 8.2 Chave reserva e YTRK v1

Código: `ref:231-288`; `src/chave-reserva.ts`.

```
S     = 17 bytes aleatórios (136 bits)
conf  = SHA-256("ytem/rec/v1/checksum" || S)[0..3)
chave = base32(S || conf)
KEK   = HKDF(S, "ytem/cripto/v1", "ytem/v1/recuperacao/kek" || 00 || user_id || id_chave, 32)
```

- `S` é sorteado; um `S` com os 17 bytes iguais é recusado na geração e no embrulho.
- `base32`: os 20 bytes de `S || conf`, lidos como inteiro big-endian de 160 bits, viram 32 símbolos do alfabeto `23456789ABCDEFGHJKLMNPQRSTUVWXYZ`, exibidos em 8 grupos de 4 separados por `-`.
- `user_id`: os 16 bytes do UUID. `id_chave`: 16 bytes.

Leitura da chave digitada:

1. Converter para maiúsculas e remover espaços, quebras de linha, `-`, `.`, `,`, `;` e os caracteres U+2010 a U+2015. Nenhum outro caractere é convertido.
2. Recusar caractere fora do alfabeto (`chave_caractere`, com o número do grupo) e tamanho diferente de 32 (`chave_tamanho`).
3. Se `conf` corresponde, a chave lida é o único candidato.
4. Caso contrário, gerar os candidatos de correção: as 992 substituições de um símbolo (32 posições × 31 símbolos) e as trocas de dois símbolos vizinhos distintos (até 31), mantendo os que passam na conferência. Sem candidatos: `chave_digitacao`.
5. Um candidato só é aceito se abrir o embrulho; havendo mais de um que abra, nenhum é aceito.

Embrulho YTRK v1 (84 bytes):

| Bytes | Campo |
|---|---|
| 0-3 | `"YTRK"` |
| 4 | versão, `01` |
| 5 | algoritmo, `01` |
| 6-7 | reservado, `00 00` |
| 8-23 | `id_chave` |
| 24-35 | nonce (12) |
| 36-83 | `AEAD(KEK, nonce, ytrk[0..36) || user_id, mestra)`: 32 + 16 bytes |

O servidor armazena apenas o embrulho e valida o seu formato. Quem tem o embrulho e a chave reserva obtém a mestra.

Não há KDF lento: a resistência a busca exaustiva vem dos 136 bits de `S`, que é sorteado e não escolhido. Como a mestra não é rotacionada, um embrulho antigo continua a abrir a mestra com a chave reserva correspondente depois que uma nova chave reserva é emitida.

## 9. YTEC v2

A chave do arquivo é selada para uma chave pública do aparelho, o que permite ao servidor cifrar sem conhecer a mestra. Gravado pelo servidor de importação (selo HPKE na chegada); implementado no leitor dos aplicativos e no servidor. Código: `src/selo.ts`; referência independente: `ref:139-227`.

### 9.1 Par de selo e registro

```
sk_selo     = subchave("selo", key_id)                      (escalar X25519, 32 bytes)
pk_selo     = X25519(sk_selo, 9)
compromisso = HMAC(subchave("ancora", key_id), "ytem/v2/selo" || user_id || u32(key_id) || pk_selo)
```

`user_id` em UTF-8. Código: `src/selo.ts:127-135`. O servidor armazena `(pk_selo, compromisso)`. `conferirRegistro` (`src/selo.ts:137-141`) recalcula os dois valores a partir da mestra; qualquer divergência resulta em `selo_trocado`.

### 9.2 Cabeçalho e blocos

| Bytes | Campo |
|---|---|
| 0-3 | `"YTEC"` |
| 4 | versão, `02` |
| 5 | tipo |
| 6 | log2 do tamanho do bloco (6 a 26) |
| 7 | reservado, `00` |
| 8-11 | `u32(key_id)` |
| 12-19 | nonce base |
| 20-51 | `enc`: chave pública efêmera do HPKE (32) |
| 52-99 | `chave_arquivo` selada: 32 + 16 |

Cada objeto recebe `chave_arquivo` e nonce base sorteados no servidor no início da importação. Selagem: `SealBase(pk_selo, info = "ytem/v2/selo/arquivo", aad = cabeçalho[0..20), pt = chave_arquivo)`, conforme RFC 9180, seções 5.1 e 6.1 (`src/selo.ts:146-166`). Os blocos seguem a seção 5, com o cabeçalho de 100 bytes na AAD (`src/selo.ts:169-172`). Saída nula do X25519 é recusada (RFC 7748, seção 6.1).

### 9.3 Metadados v2 e hash_sha_conta

```
pre  = 02 || u32(key_id)
blob = pre || enc (32) || SealBase(pk_selo, info = "ytem/v2/selo/meta", aad = pre, pt = json)
```

Código: `src/selo.ts:207-216`. O JSON pode incluir `sha256Original`; a deduplicação usa `hash_sha_conta` (seção 7), calculado no aparelho.

### 9.4 Propriedades

- O servidor sela durante a importação; o aparelho abre.
- O modo base do HPKE não autentica o remetente: qualquer detentor de `pk_selo` produz objetos v2 que o aparelho abre.
- O X25519 é o único componente assimétrico. Um adversário que armazene objetos v2 e obtenha no futuro um computador quântico capaz de resolver o logaritmo discreto em curvas elípticas recupera a chave do arquivo. Objetos v2 já gravados só são protegidos contra isso por recifragem.

## 10. Formatos híbridos: YTPK, YTKE e YTEC v3

Formatos com KEM híbrido X25519 + ML-KEM, definidos nesta especificação e implementados em TypeScript (`src/kem-hibrido.ts`, `src/ytec-v3.ts`). O ML-KEM vem de `@noble/post-quantum` 0.7.1, versão fixada em `package.json:15` e conferida com os vetores NIST ACVP de ML-KEM-768 e ML-KEM-1024 (`test/pq-kem.test.mjs`).

### 10.1 Esquemas e combinador

| Esquema | Componentes | `ek_PQ` | `ct_PQ` | Rótulo | Leitura |
|---|---|---|---|---|---|
| `0x0001` | X25519 + ML-KEM-768 | 1184 | 1088 | `"ytem/kem/1/x25519-mlkem768"` | aceito |
| `0x0002` | X25519 + ML-KEM-1024 (padrão) | 1568 | 1568 | `"ytem/kem/1/x25519-mlkem1024"` | aceito |
| `0x00F0` | somente X25519 | | | | recusado: `rebaixamento` |
| `0x0101` | reservado (X25519 + ML-KEM-1024 + HQC) | | | | recusado: `esquema` |
| outros | | | | | recusado: `esquema` |

Código: `src/kem-hibrido.ts:36-58`. Componentes X25519: chave pública, texto cifrado (pública efêmera) e segredo de 32 bytes.

Encapsulamento, com `r` de 64 bytes aleatórios (`src/kem-hibrido.ts:146-172`):

```
(ct_PQ, ss_PQ) = ML-KEM.Encaps(ek_PQ, m = r[0..32))
ct_T           = X25519(r[32..64), 9)
ss_T           = X25519(r[32..64), ek_T)        (saída nula: erro)
ss             = SHA3-256(ss_PQ || ss_T || ct_PQ || ct_T || ek_PQ || ek_T || rótulo)
ct             = ct_PQ || ct_T
```

O combinador (`src/kem-hibrido.ts:84-86`) segue o combinador UG de draft-irtf-cfrg-hybrid-kems-12, seção 5.1.3. Todos os campos têm tamanho fixo por esquema, o rótulo vem por último e nenhum rótulo é sufixo de outro. O ML-KEM.Encaps aplica a verificação de módulo da chave de encapsulamento (FIPS 203, seção 7.2); o desencapsulamento usa rejeição implícita. A construção não é compatível com X-Wing.

### 10.2 Par derivado da mestra

```
seed_PQ = HKDF(mestra, "ytem/cripto/v1", "ytem/v3/kem/" || hex4(esquema) || "/mlkem/" || decimal(key_id), 64)
sk_T    = HKDF(mestra, "ytem/cripto/v1", "ytem/v3/kem/" || hex4(esquema) || "/x25519/" || decimal(key_id), 32)
(ek_PQ, dk_PQ) = ML-KEM.KeyGen(d || z = seed_PQ)
ek_T    = X25519(sk_T, 9)
```

`hex4`: 4 dígitos hexadecimais minúsculos. `key_id` de 1 a 2^32 - 1. Código: `src/kem-hibrido.ts:120-131`. O par é determinístico: quem recupera a mestra (seção 8) recupera o par. Os rótulos são distintos do par de selo v2.

### 10.3 YTPK v1

Cabeçalho comum a YTPK e YTKE (12 bytes): `magia (4) | 01 | u16(esquema) | 00 | u32(key_id)`.

```
YTPK = cabeçalho("YTPK") || ek_PQ || ek_T (32)
```

O tamanho deve ser exato: 1228 bytes (`0x0001`) ou 1612 bytes (`0x0002`). Código: `src/kem-hibrido.ts:98-111`.

### 10.4 YTKE v1

```
cab     = cabeçalho("YTKE")
k || n  = HKDF(ss, "ytem/v3/selo", "ytem/v3/selo/aead" || pref(uso) || cab, 44)      (k: 32 bytes, n: 12 bytes)
YTKE    = cab || ct_PQ || ct_T || AEAD(k, n, cab || pref(uso) || pref(aad), claro)
```

`uso` tem de 1 a 255 bytes; `aad` tem no máximo 65535 bytes. Com claro de 32 bytes, o YTKE tem 1180 bytes (`0x0001`) ou 1660 bytes (`0x0002`). Código: `src/kem-hibrido.ts:196-252`.

Ordem de validação na abertura: estrutura; política (seção 10.7); esquema igual ao do par (senão `rebaixamento`); `key_id` igual ao do par (senão `geracao`); tamanho; KEM; tag (falha: `selo`).

### 10.5 Registro da pública

```
compromisso = HMAC(subchave("ancora", key_id), "ytem/v3/kem/registro" || pref(user_id) || YTPK)
```

`user_id` em UTF-8. A subchave é a mesma do registro v2, com rótulo distinto. `conferirRegistro` exige YTPK válido, esquema e `key_id` iguais aos esperados, pública igual à derivada da mestra e compromisso válido; caso contrário, `selo_trocado`. Código: `src/kem-hibrido.ts:259-275`.

### 10.6 YTEC v3

Núcleo (52 bytes):

| Bytes | Campo |
|---|---|
| 0-3 | `"YTEC"` |
| 4 | versão, `03` |
| 5 | tipo |
| 6 | log2 do tamanho do bloco (6 a 26) |
| 7 | reservado, `00` |
| 8-11 | `u32(key_id)` |
| 12-19 | nonce base |
| 20-51 | compromisso |

```
compromisso = HMAC(chave_arquivo, "ytem/v3/compromisso" || núcleo[0..20))
envelope    = YTKE(uso = "ytem/v3/selo/arquivo", aad = núcleo || user_id, claro = chave_arquivo)
objeto      = núcleo || u16(len(envelope)) || envelope || bloco_0 || ... || bloco_(n-1)
nonce_i     = nonce_base || u32(i)
aad_i       = núcleo || final
```

`user_id` em UTF-8. O comprimento do envelope deve ser exatamente o do YTKE com claro de 32 bytes no esquema indicado. O envelope não entra na AAD dos blocos. Código: `src/ytec-v3.ts:32-78`.

Abertura (`src/ytec-v3.ts:57-100`): leitura da estrutura, abertura do envelope com a política, conferência do compromisso antes do primeiro bloco (`compromisso` em caso de falha) e leitura dos blocos como na seção 5. O compromisso vincula o núcleo a uma única `chave_arquivo` e compensa a ausência de compromisso de chave do AES-GCM: um envelope que entregue outra chave é recusado antes da leitura dos blocos. Como no YTEC v2, o envelope não autentica o remetente; qualquer detentor da pública produz objetos v3 válidos.

Após um reembrulho, o `key_id` do núcleo continua sendo o da escrita original; o `key_id` em vigor é o do envelope.

### 10.7 Política e reembrulho

O leitor declara os esquemas aceitos no contexto, em geral exatamente o esquema registrado (`src/kem-hibrido.ts:182-185`). Esquema fora da lista, lista vazia ou lista que contenha `0x00F0` resultam em `rebaixamento`.

- Servidor, sem chave: `reembrulhar` valida a estrutura do objeto, a do envelope novo e a política, e substitui apenas o envelope (`src/ytec-v3.ts:106-111`). O servidor não consegue verificar que o envelope novo abre.
- Aparelho: `novoEnvelopeParaObjeto` abre o envelope atual, confere o compromisso e sela a mesma `chave_arquivo` para a nova pública (`src/ytec-v3.ts:115-119`). Os blocos não são recifrados.

### 10.8 Identificadores reservados

`0x0101` está reservado para um esquema com X25519, ML-KEM-1024 e HQC; leitores o recusam com `esquema`.

## 11. Validações do leitor

Todo leitor recusa a entrada inteira quando qualquer verificação falha. As implementações deste repositório só devolvem texto claro depois de verificar todas as tags, e as mensagens de erro contêm apenas um código. Um leitor que libere blocos à medida que os autentica (por exemplo, em leitura por intervalo) só detecta truncamento no bloco final.

| Formato | Recusa | Código |
|---|---|---|
| YTEC v1 | menos de 80 bytes; magia; versão ≠ `01`; tipo > `01`; log2 fora de 6-26; byte 7 ≠ `00`; tag do envelope; menos de 16 bytes restantes; tag de bloco | `ref:41-89` |
| meta v1 | menos de 33 bytes; versão ≠ `01`; tag | `ref:99-105` |
| YTMD v1 | magia; menos de 38 bytes; versão ≠ `01`; byte 5 ≠ `00`; `key_id` = 0; tag | `ref:307-320` |
| YTRK v1 | tamanho ≠ 84; magia; versão ou algoritmo ≠ `01`; bytes 6-7 ≠ `00`; tag | `ref:277-288` |
| Chave reserva digitada | caractere fora do alfabeto; tamanho ≠ 32; conferência sem candidato de correção | `ref:240-269` |
| YTEC v2 | magia; versão ≠ `02`; menos de 100 bytes; tipo, reservado ou log2 inválidos; saída nula do X25519; tag | `src/selo.ts:152-202` |
| YTPK, YTKE | magia; versão ≠ `01`; byte 7 ≠ `00`; esquema desconhecido ou `0x00F0`; tamanho diferente do exato | `src/kem-hibrido.ts:98-111`, `src/kem-hibrido.ts:219-225` |
| YTEC v3 | magia; versão ≠ `03`; tipo, reservado ou log2 inválidos; envelope truncado ou de tamanho inexato; política; compromisso; tag | `src/ytec-v3.ts:35-100` |

## 12. Versionamento

Cada formato binário começa com uma magia de 4 bytes seguida de um byte de versão; meta v1 e meta v2 são identificadas pelo primeiro byte (`01` ou `02`). YTEC v1, v2 e v3 compartilham a magia `"YTEC"` e diferem no byte 4; cada leitor recusa as outras versões com `versao`. Bytes reservados devem ser `00`. Em YTPK e YTKE, o campo `u16(esquema)` permite acrescentar KEMs sem nova versão de formato.

| Formato | Produzido por | Lido por |
|---|---|---|
| YTEC v1 | aplicativos (envio do aparelho) | aplicativos, web |
| YTMD v1 | aplicativos | aplicativos, web |
| meta v1 | (formato anterior) | aplicativos, web |
| YTEC v2, meta v2 | servidor de importação (selo HPKE na chegada) | aplicativos, web |
| YTRK v1 | aplicativos | aplicativos, web |
| YTBS v1 | aplicativo Android | aplicativo Android |
| YTPK v1, YTKE v1, YTEC v3 | `src/` | `src/` |

## 13. Considerações de segurança

### 13.1 Dados visíveis ao servidor

| Dado | Base |
|---|---|
| Tamanho do objeto cifrado e SHA-256 do texto cifrado | comportamento do servidor |
| Quantidade de itens, datas e horas de envio | comportamento do servidor |
| Tamanho do blob de metadados: múltiplo de 256 bytes no YTMD; exato na meta v1 | seção 6 |
| `hash_conta`: igualdade de conteúdo dentro da conta | seção 7 |
| `origem` (`galeria` ou `arquivos`), pedido de vínculo, `formato`, `cifrado`, existência de miniatura | comportamento do servidor |
| Em mídias do WhatsApp: que o item pertence a uma conversa e em quantas conversas a mesma mídia aparece | comportamento do servidor |
| Endereço IP das conexões | transporte |
| Identificador da conta, presente no caminho de cada objeto no armazenamento | comportamento do servidor |
| Nas importações: o provedor de origem | comportamento do servidor |
| `pk_selo` e compromisso de registro | seção 9.1 |
| Nas importações: conteúdo em claro durante a importação e nome do arquivo no provedor | seção 13.2 |

Para itens cifrados, o servidor recusa nome, tipo, mime, datas, dimensões, duração e caminho em claro. O nome do objeto no armazenamento é `o_<uuid>` aleatório; na configuração padrão, o servidor recusa o formato de nome anterior, `arq_<SHA-256 do original>`.

### 13.2 Importações

Importações de Google Fotos, Google Drive, Dropbox e OneDrive transitam pelo servidor de importação, que grava YTEC v2 com o selo HPKE aplicado na chegada. O servidor baixa o arquivo do provedor, gera `chave_arquivo`, sela-a para `pk_selo` (seção 9) e cifra o conteúdo. Para permitir a retomada de envios em partes, o servidor guarda `chave_arquivo` cifrada com uma chave do próprio servidor. Essa cópia é apagada ao concluir, falhar ou cancelar a importação, e por uma rotina de limpeza após 7 dias; enquanto existe, quem controla a chave do servidor pode decifrar o arquivo. Os tokens OAuth dos provedores ficam no banco de dados, cifrados com a mesma chave do servidor.

Na configuração padrão, o servidor exige a chave pública de selo para iniciar uma importação e recusa o pedido sem ela (`selo-obrigatorio`).

### 13.3 Dados não visíveis ao servidor

- A mestra, as 24 palavras e a chave reserva. O servidor guarda apenas o embrulho YTRK.
- A `chave_arquivo` de arquivos enviados pelo aparelho. Nas importações, aplica-se a cópia temporária da seção 13.2.
- Para arquivos enviados pelo aparelho: conteúdo, nome, pasta, caminho, tipo, mime, datas de captura e de modificação, dimensões, duração e SHA-256 do original.

### 13.4 Fora do modelo de segurança

- Aparelho desbloqueado sob controle de terceiros; conta iCloud sob controle de terceiros, já que a mestra é sincronizada pelas Chaves do iCloud.
- Perda simultânea do aparelho, da chave reserva e das 24 palavras. Não há recuperação pelo servidor.
- Tamanho exato do original, que se calcula a partir do tamanho do objeto cifrado (cabeçalho fixo mais 16 bytes por bloco de 4 MiB), e padrão de acesso (horários, frequência, rede).
- Conteúdo das importações durante o processamento no servidor (seção 13.2).
- Autenticação do remetente: o selo v2 e o YTKE não identificam quem selou; um servidor ativo pode produzir itens importados.
- Metadados sem `cab` (meta v1) não são vinculados ao objeto (seção 6.2).
- Objetos v2 armazenados diante de um adversário quântico futuro (seção 9.4).
- Compromisso de chave no YTEC v1 (seção 5).
- Transporte (TLS) e assinaturas de longa duração.

## 14. Escopo e premissas

- A especificação descreve formatos e protocolos. A conformidade de uma implementação é verificada com os vetores da seção 15.
- YTEC v1: gravado pelos aplicativos, que cifram no aparelho os arquivos enviados, com metadados YTMD v1.
- YTEC v2: gravado pelo servidor de importação (selo HPKE na chegada), implementado no leitor e no servidor.
- O servidor observa tamanho, datas, quantidade de itens, igualdade de conteúdo dentro da conta e endereço IP (seção 13.1).
- A recuperação depende de um destes: aparelho com a mestra, cópia sincronizada (Chaves do iCloud ou Block Store), 24 palavras ou chave reserva com o embrulho YTRK.
- YTPK, YTKE e YTEC v3: especificados e implementados em `src/`.

## 15. Vetores de teste

| Arquivo | Conteúdo | Origem | Teste |
|---|---|---|---|
| `vectors/cripto-vetores.json` | subchaves, objetos YTEC v1, meta v1, hash_conta, 24 palavras, chave reserva e YTRK (`recuperacao`), YTEC v2 (`selo`) | `reference/gerar-vetores.mjs`, `reference/gerar-vetores-selo.mjs` | `test/formato.test.mjs`, `test/chave-reserva.test.mjs`, `test/selo.test.mjs` |
| `vectors/metadados-vetores.json` | YTMD v1: subchave, preenchimento, `cab`, blobs e casos negativos | `reference/gerar-vetores-ytmd.mjs` | `test/metadados.test.mjs` |
| `vectors/cripto-pq-vetores.json` | YTPK v1, YTKE v1, YTEC v3 | `reference/gerar-vetores-pq.mjs` | `test/pq-ytec3.test.mjs` |
| `vectors/hpke-rfc9180-vetores.json` | RFC 9180, modo base, X25519, AEAD AES-128-GCM e AES-256-GCM | repositório cfrg/draft-irtf-cfrg-hpke | `test/hpke-aes128.test.mjs`, `test/selo.test.mjs` |
| `vectors/mlkem-nist-acvp-vetores.json` | ML-KEM-768 e ML-KEM-1024: keyGen, encapsulamento, desencapsulamento, verificação da chave | NIST ACVP-Server | `test/pq-kem.test.mjs` |
| `vectors/bip39/` | listas BIP39 em inglês e português | BIP39 | `test/formato.test.mjs` |

Todos os valores binários estão em hexadecimal. As entradas são fixas; nenhum valor é segredo. Os testes regeneram `cripto-vetores.json` e `metadados-vetores.json` e exigem que o resultado seja idêntico aos arquivos gravados.

YTEC v2, YTRK, YTMD, YTPK, YTKE e YTEC v3 são conferidos por duas implementações independentes: a referência em `node:crypto` (`reference/` ou o próprio teste) e os módulos TypeScript (`src/`). YTEC v1, meta v1, hash_conta e BIP39 são conferidos pela referência. Para YTRK, os testes também cobrem a leitura da chave digitada, a correção de um símbolo e de dois vizinhos trocados (`recuperacao.conserto`) e as recusas (`recuperacao.recusa`).
