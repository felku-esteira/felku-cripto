# Agilidade criptográfica e posição sobre criptografia pós-quântica

[Português](#português) · [English](AGILIDADE-CRIPTOGRAFICA.en.md)

## Português

Este documento resume como os formatos do Felku Cloud podem trocar de algoritmo e quais partes dependem de criptografia assimétrica. Os detalhes byte a byte estão na [especificação](ESPECIFICACAO-CRIPTOGRAFICA.pt.md).

### O que não depende de reticulados nem de curvas elípticas

- Arquivos e metadados são cifrados com AES-256-GCM sob chaves derivadas por HKDF-SHA256 de uma chave mestra de 32 bytes gerada no aparelho (seções 3 a 6).
- Esses primitivos são simétricos. Um computador quântico reduz a margem da busca exaustiva em chaves de 256 bits (algoritmo de Grover); a margem restante fica em torno de 128 bits, que continua folgada.
- A chave reserva tem 136 bits aleatórios. É simétrica, mas a folga contra um computador quântico é menor que a da mestra.
- Todos os arquivos gravados pelos aplicativos usam o YTEC v1, que só tem componentes simétricos.

### Onde há criptografia assimétrica

| Formato | Quem grava | Componente assimétrico | Estado |
|---|---|---|---|
| YTEC v1 | Aplicativos | nenhum | em uso |
| YTEC v2 | Servidor de importação | X25519 (HPKE, RFC 9180) | em uso; seção 9.4 descreve a exposição |
| YTPK, YTKE, YTEC v3 | Biblioteca de referência | X25519 + ML-KEM, híbrido | especificado e testado; os aplicativos ainda não gravam esses formatos |

Um adversário que armazene objetos YTEC v2 e obtenha no futuro um computador quântico capaz de resolver o logaritmo discreto em curvas elípticas recupera a chave de cada arquivo. A proteção desses objetos é a recifragem (seção 9.4).

### Como o desenho permite trocar de algoritmo

- **Formatos versionados.** Cada formato tem identificador e versão (seção 12); o leitor recusa versões e esquemas desconhecidos.
- **Registro de esquemas de KEM.** O YTEC v3 identifica o esquema por um campo de 2 bytes: `0x0001` (X25519 + ML-KEM-768), `0x0002` (X25519 + ML-KEM-1024, padrão), `0x00F0` (somente X25519, recusado como rebaixamento) e `0x0101` (reservado para um terceiro KEM) (seção 10.1 e 10.8).
- **Híbrido.** O combinador segue o combinador UG de draft-irtf-cfrg-hybrid-kems (seção 10.1). Sob as hipóteses desse combinador, o segredo derivado continua protegido enquanto pelo menos um dos dois componentes resistir.
- **Reembrulho.** A chave de cada arquivo é aleatória e fica embrulhada em um envelope; trocar o algoritmo de embrulho não exige recifrar o conteúdo (seção 10.7).
- **Parâmetros fixados.** O ML-KEM vem de `@noble/post-quantum` 0.7.1, versão fixada e conferida com os vetores NIST ACVP.

### Posição

O NIST padronizou o ML-KEM como FIPS 203 em agosto de 2024. Acompanhamos as publicações de criptoanálise sobre reticulados estruturados e as orientações de órgãos como NIST, NSA e NCSC. Se um parâmetro ou algoritmo for alterado, o desenho acima permite publicar um novo esquema, ler os formatos antigos e reembrulhar as chaves.

Dúvidas e relatos: `SECURITY.md`.
