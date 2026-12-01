# Modelo de ameaça

Este modelo vale para os formatos e módulos descritos em `docs/ESPECIFICACAO-CRIPTOGRAFICA.pt.md`. Ele diz contra quem a criptografia foi pensada e o que fica de fora. Auditável, não auditado: nada aqui foi confirmado por revisão independente.

## Ativos

- Conteúdo dos arquivos e das miniaturas.
- Metadados: nome, pasta, datas, tipo, dimensões, duração.
- A chave mestra (32 bytes), as 24 palavras e a chave reserva.
- A relação entre itens da mesma conta (igualdade de conteúdo via `hash_conta`).

## Adversários considerados

1. **Quem lê o armazenamento** (provedor de objetos, vazamento de credenciais do armazenamento, cópia de versões antigas), sem acesso ao aparelho. Não deve conseguir abrir nenhum arquivo ou metadado.
2. **Servidor curioso ou comprometido**, inclusive com a chave de serviço do banco. Lê tudo que o servidor lê, pode trocar linhas, metadados e envelopes, pode recusar ou atrasar respostas. Não deve conseguir ler arquivos enviados do celular nem fazer o aparelho aceitar um objeto adulterado sem erro.
3. **Servidor ativo que tenta rebaixar** o esquema da proposta 1.3: trocar a chave pública registrada, entregar um envelope "só clássico", mover envelope entre objetos.
4. **Quem grava dados hoje e quebra o X25519 no futuro** (computador quântico). Só importa para o selo v2 e para o que a proposta 1.3 trata.
5. **Ladrão de celular bloqueado**, sem o código de desbloqueio.

## O que a criptografia tenta garantir

- **Confidencialidade** do conteúdo e dos metadados cifrados contra os adversários 1, 2 e 5.
- **Integridade**: byte trocado, bloco reordenado, truncamento na fronteira de bloco, cabeçalho de outro objeto e envelope de outro item falham na abertura.
- **Separação de contextos**: cada subchave tem rótulo próprio (`envelope`, `meta`, `metadados`, `dedup`, `selo`, `ancora`).
- **Sem reuso de nonce**: nonce base de 8 bytes aleatórios mais contador de 32 bits por bloco; subchave única por geração nos metadados.
- **Resistência a rebaixamento** na proposta 1.3: o leitor aceita exatamente o esquema registrado.

## Fora do modelo (não protege)

- Aparelho desbloqueado e comprometido; conta do iCloud comprometida (a mestra viaja pelas Chaves do iCloud).
- Perda da chave: sem aparelho, chave reserva e 24 palavras, os arquivos não abrem. Não há recuperação pelo servidor.
- Tamanho do objeto, datas, quantidade de itens, IP e padrão de acesso.
- O servidor durante **importações** de Google Fotos, Dropbox e OneDrive: ele vê o arquivo em claro.
- Servidor que fabrica itens importados: o selo HPKE em modo base não autentica o remetente.
- Troca de metadados entre itens da mesma conta enquanto a conferência de `cab` não rodar no download.
- Transporte (TLS) e assinaturas de longa duração.

## O que pedimos que tentem quebrar

1. Abrir um arquivo ou metadado sem a mestra, a chave reserva ou as 24 palavras, só com o que o servidor guarda.
2. Fazer o leitor aceitar um objeto adulterado.
3. Colisão ou reuso de nonce.
4. Confusão entre usos das subchaves: algum par de contextos que dê a mesma chave.
5. Aprender, pelo `hash_conta`, mais do que igualdade dentro da conta.
6. Na proposta 1.3: rebaixar o esquema, explorar a ausência de compromisso de chave no AES-GCM do v1, o envelope fora da AAD, o combinador do KEM e a derivação do par ML-KEM a partir da mestra.
7. Divergência entre implementações (TypeScript e a referência em `node:crypto`) tratando a mesma entrada de forma diferente.

## Perguntas abertas

- `@noble/post-quantum` não tem auditoria de terceiros: basta a conferência com vetores NIST e referência cruzada?
- O combinador SHA3-256 e a ordem dos campos; o rótulo do KEM deveria incluir `user_id` e `uso`?
- Derivar o par ML-KEM da mestra por HKDF-SHA256 (64 bytes = d || z) é aceitável?
- `HMAC-SHA256(chave, rótulo || bytes 0-19 do núcleo)` basta como compromisso de chave do AES-GCM por bloco?
- O núcleo imutável no reembrulho e o envelope fora da AAD dos blocos: há ataque de troca?
- Chave reserva com 136 bits: subir para 160 ou 256?
