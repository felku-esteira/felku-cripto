# Política de segurança

[Português](#português) · [English](#english)

---

## Português

### Escopo

Dentro do escopo:

- a especificação (`docs/`) e o modelo de ameaça;
- as implementações de referência (`src/`, `reference/`), os vetores (`vectors/`) e os testes (`test/`);
- divergências entre a especificação, as implementações e os vetores.

Fora do escopo:

- aplicativos, servidor e infraestrutura do Felku Cloud. Relatos sobre eles podem ser enviados pelos mesmos canais, sem compromisso com os prazos abaixo;
- bibliotecas de terceiros, como `@noble/*`. Relate aos respectivos mantenedores.

### Como relatar

Não abra issues públicas para falhas de segurança.

- E-mail: `security@felku.com.br`.
- Relatório privado de vulnerabilidades do GitHub (aba Security deste repositório). Use este canal se não houver confirmação por e-mail em 72 horas.

Inclua: descrição do problema, passos ou vetor para reproduzir, impacto segundo `MODELO-DE-AMEACA.md` e, se houver, uma proposta de correção.

### Prazos

- Confirmação de recebimento: até 72 horas.
- Avaliação inicial e estimativa de correção: comunicadas após a confirmação.
- Divulgação coordenada: até 90 dias a partir do relato, ou em data acordada com quem relatou.
- Quem relatar recebe crédito na divulgação, se desejar.

### Pesquisa de boa-fé

Não tomaremos medidas legais contra pesquisa de boa-fé que respeite esta política: sem acesso a dados de terceiros, sem degradação de serviço e sem divulgação antes do prazo acordado.

### Recompensa

Não há programa de recompensa. Relatos não são remunerados.

---

## English

### Scope

In scope:

- the specification (`docs/`) and the threat model;
- the reference implementations (`src/`, `reference/`), the vectors (`vectors/`) and the tests (`test/`);
- divergences between the specification, the implementations and the vectors.

Out of scope:

- the Felku Cloud apps, server and infrastructure. Reports about them may be sent through the same channels, without commitment to the timelines below;
- third-party libraries such as `@noble/*`. Report to their maintainers.

### How to report

Do not open public issues for security flaws.

- Email: `security@felku.com.br`.
- GitHub private vulnerability reporting (Security tab of this repository). Use this channel if there is no email acknowledgement within 72 hours.

Include: a description of the issue, steps or a vector to reproduce it, the impact under `MODELO-DE-AMEACA.md` and, if available, a proposed fix.

### Timelines

- Acknowledgement: within 72 hours.
- Initial assessment and estimated fix date: sent after acknowledgement.
- Coordinated disclosure: up to 90 days from the report, or on a date agreed with the reporter.
- Reporters are credited in the disclosure if they wish.

### Good-faith research

We will not take legal action against good-faith research that follows this policy: no access to third-party data, no service degradation, and no disclosure before the agreed date.

### Rewards

There is no bug bounty program. Reports are not paid.
