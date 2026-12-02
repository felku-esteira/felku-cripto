# Modelo de ameaça

Aplica-se aos formatos de `docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md`. As referências a seções apontam para esse documento.

## Ativos

| Ativo | Observação |
|---|---|
| Conteúdo dos arquivos e das miniaturas | |
| Metadados: nome, pasta, caminho, datas, tipo, mime, dimensões, duração | |
| Chave mestra (32 bytes), 24 palavras, chave reserva | equivalentes: cada uma dá acesso a todos os dados da conta |
| Chaves de arquivo | uma por arquivo, compartilhada com a miniatura |
| Relação entre itens da mesma conta | igualdade de conteúdo exposta por `hash_conta` |

## Fronteiras de confiança

| Componente | Confiança | Conhece |
|---|---|---|
| Aparelho (aplicativo, Keychain ou Keystore) | confiável enquanto não comprometido | mestra e todas as subchaves |
| Conta iCloud (iOS) | confiável; sincroniza a mestra | mestra |
| Servidor e banco de dados | não confiável para confidencialidade do conteúdo enviado pelo aparelho | metadados da seção 13.1, embrulho YTRK, `pk_selo`; conteúdo em claro durante importações |
| Armazenamento de objetos | não confiável | objetos cifrados e seus nomes |
| Provedores de importação (Google Fotos, Dropbox, OneDrive) | fora do sistema | conteúdo em claro |
| Rede | não confiável; protegida por TLS, fora do escopo | endereço IP, horários, volumes |

## Adversários

| # | Adversário | Capacidade | Objetivo de segurança |
|---|---|---|---|
| A1 | Leitor do armazenamento | lê objetos e versões antigas; sem acesso ao aparelho | não obter conteúdo nem metadados cifrados |
| A2 | Servidor curioso ou comprometido | lê e altera tudo que o servidor guarda, inclusive com a chave de serviço do banco; troca linhas, metadados e envelopes; recusa ou atrasa respostas | não ler arquivos enviados pelo aparelho; alteração de objetos existentes é detectada na abertura |
| A3 | Servidor ativo contra a proposta 1.3 | substitui a pública registrada, oferece envelope somente X25519, move envelopes entre objetos | o leitor aceita apenas o esquema registrado (seção 10.7) |
| A4 | Coleta agora, decifra depois | armazena dados hoje e dispõe no futuro de um computador quântico relevante | relevante para objetos v2 (seção 9.4); tratado pela proposta 1.3 |
| A5 | Posse física de aparelho bloqueado | sem o código de desbloqueio | depende do armazenamento de chaves do sistema (seção 4.1) |

## Objetivos de segurança

- Confidencialidade do conteúdo e dos metadados cifrados contra A1, A2 e A5, para arquivos enviados pelo aparelho.
- Integridade: alteração de qualquer byte, reordenação de blocos, truncamento na fronteira de bloco, cabeçalho de outro objeto ou envelope de outro item causam falha na abertura (seções 5, 9.2 e 10.6).
- Separação de domínio: cada subchave e cada derivação usam um rótulo próprio (seção 4.2).
- Unicidade de nonce: nonce de bloco = nonce base aleatório de 8 bytes || contador de 32 bits, sob uma chave por arquivo (a miniatura compartilha a chave e precisa de nonce base próprio); nonce do envelope v1 e nonces de metadados aleatórios de 96 bits; no YTKE, chave e nonce derivados por HKDF de um segredo de KEM novo a cada selagem.
- Resistência a rebaixamento na proposta 1.3 (seção 10.7).

## Fora de escopo

- Aparelho desbloqueado e comprometido; conta iCloud comprometida.
- Perda simultânea do aparelho, da chave reserva e das 24 palavras. Não há recuperação pelo servidor.
- Tamanho dos objetos, datas, quantidade de itens, endereço IP e padrão de acesso.
- Conteúdo em claro no servidor durante importações (seção 13.2).
- Fabricação de itens pelo servidor: o selo HPKE em modo base e o YTKE não autenticam o remetente.
- Troca de metadados entre itens da mesma conta enquanto `cab` não for conferido no download (seção 6.2).
- Transporte (TLS) e assinaturas de longa duração.

## Alvos para revisão

1. Obter conteúdo ou metadados sem a mestra, a chave reserva ou as 24 palavras, apenas com os dados guardados pelo servidor.
2. Fazer um leitor aceitar um objeto alterado.
3. Colisão ou reutilização de nonce.
4. Dois contextos de derivação que produzam a mesma chave.
5. Obter de `hash_conta` mais informação do que igualdade dentro da conta.
6. Na proposta 1.3: rebaixamento de esquema; ausência de compromisso de chave no AES-GCM do v1; envelope fora da AAD dos blocos; o combinador; a derivação do par ML-KEM a partir da mestra.
7. Entradas tratadas de forma diferente por `src/` e por `reference/`.

## Questões abertas

- `@noble/post-quantum` não tem auditoria independente. A conferência com os vetores NIST ACVP e a referência cruzada são suficientes?
- Combinador SHA3-256 e ordem dos campos: o rótulo do KEM deveria incluir `user_id` e `uso`?
- A derivação do par ML-KEM da mestra por HKDF-SHA256 (64 bytes = `d || z`) é aceitável?
- `HMAC-SHA256(chave_arquivo, rótulo || núcleo[0..20))` é suficiente como compromisso de chave para o AES-GCM por bloco?
- Com o núcleo imutável no reembrulho e o envelope fora da AAD dos blocos, existe ataque de substituição?
- A chave reserva tem 136 bits de entropia. Convém aumentar para 160 ou 256 bits?
