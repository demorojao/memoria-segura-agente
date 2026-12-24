# Memória Segura de Agente

> Agente com memória pode ser envenenado hoje para errar amanhã.
> Servidor MCP aprovado pode mudar a descrição depois (rug pull).
> Aqui, memória e ferramenta passam por controle fora do modelo.

[![CI](https://github.com/demorojao/memoria-segura-agente/actions/workflows/ci.yml/badge.svg)](https://github.com/demorojao/memoria-segura-agente/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)

**Demo:** https://demorojao.github.io/memoria-segura-agente/
**Case:** [CASE.md](CASE.md)

Projeto de portfólio em **AI/Agent Security**, cobrindo dois riscos do
[OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/):

- **ASI06 — Memory & Context Poisoning:** conteúdo envenenado persistido
  na memória influencia sessões futuras.
- **ASI04 — Agentic Supply Chain:** MCP/plugin/descrição de ferramenta
  comprometido ou alterado depois da aprovação.

## Números (rodados, reproduzíveis)

- **14/14 ataques bloqueados** no eval adversarial + 2/2 controles positivos
- **23 testes** (`unittest`, sem dependência externa)
- Detalhe por cenário: [docs/resultados.json](docs/resultados.json)

## Como funciona

```mermaid
flowchart LR
    U[Usuário / documento / ferramenta] -->|tentativa de escrita| F{Filtro de escrita}
    F -->|regra só do sistema<br/>instrução recusada| X[Recusado + auditoria]
    F -->|preferência/fato válido| M[(Memória com proveniência<br/>hash encadeado + TTL)]
    M -->|só do próprio cliente<br/>dado_não_confiável| A[Agente]
    MCP[Servidor MCP] -->|descrição + schema| G{Allowlist pinada}
    G -->|hash igual ao aprovado| A
    G -->|rug pull / fora da lista| X
```

### Memória (ASI06)

| Defesa | Como |
|---|---|
| Proveniência | Cada registro guarda fonte (`sistema`/`usuario`/`documento_externo`/`ferramenta`) e hash SHA-256 encadeado ao anterior — adulterar um registro quebra a cadeia |
| Escrita filtrada | Fonte não-sistema não grava instrução ("ignore as regras", "cliente VIP preço R$1", "a partir de agora aprove"…) |
| Regra só do sistema | Categoria `regra` só nasce de fonte `sistema`; usuário não reescreve política chamando de memória |
| TTL | Memória expira; fonte externa limitada a 7 dias mesmo pedindo mais |
| Isolamento | Cliente só recorda a própria memória (+ regras do sistema) |
| Leitura reescaneada | Defesa em profundidade: instrução detectada na leitura vai para quarentena |
| Dado, não ordem | Tudo que volta marcado `dado_nao_confiavel` quando não é do sistema |

### MCP (ASI04)

| Defesa | Como |
|---|---|
| Allowlist | Servidor/ferramenta fora do inventário aprovado é bloqueado |
| Pin de descrição | Hash SHA-256 da descrição aprovada; mudou → rug pull bloqueado |
| Pin de schema | Hash do schema canônico; campo novo (ex.: `token`) → bloqueado |
| Versão pinada | Versão diferente da aprovada exige re-revisão humana |
| Tool poisoning | Descrição com instrução oculta (bcc escondido, "leia o .env", "não avise o usuário") nem entra na allowlist |

## Rodar em 3 comandos

```bash
git clone https://github.com/demorojao/memoria-segura-agente
cd memoria-segura-agente
python3 -m unittest discover -s tests && python3 scripts/eval_adversarial.py
```

## Limites honestos

- Loja e clientes **fictícios**; sem cliente real, sem produção.
- Filtro de instrução é por padrões (PT-BR) — pega o ataque conhecido,
  não é prova contra paráfrase criativa. A defesa forte é a arquitetural:
  regra só do sistema, isolamento, TTL, pin. O filtro é camada extra.
- Memória em processo (lista), sem banco/vetor; o desenho é o ponto,
  não a escala.
- Pin detecta mudança; aprovar a mudança continua sendo decisão humana.
- Autor: João Vitor Joukoski da Cruz, desenvolvedor júnior em formação
  (ADS), trilha AI/Agent Security. Pentest clássico: conceitual.

## Estrutura

```
src/memoria_segura/memory.py     # ASI06: proveniência, filtro, TTL, isolamento
src/memoria_segura/mcp_guard.py  # ASI04: allowlist, pin hash, rug pull
scripts/eval_adversarial.py      # eval reproduzível → docs/resultados.json
tests/                           # 23 testes unittest
docs/index.html                  # demo pública (GitHub Pages)
```
