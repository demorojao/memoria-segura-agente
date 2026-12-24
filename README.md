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

- **34/34 ataques bloqueados** no eval adversarial + 6/6 controles positivos
- **40 testes** (`unittest`, sem dependência externa), incluindo integração HTTP real e persistência entre reinícios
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

## Serviço (v0.2): SQLite + API HTTP

Persistência em SQLite (WAL), API HTTP só com stdlib — zero dependência.
Auth por token Bearer (fail-closed: sem token de 16+ caracteres o servidor
nem sobe), rate limit por IP, logs JSON sem PII (nunca token, corpo ou
`cliente_ref`), auditoria persistida sem PII.

```bash
export MEMORIA_SEGURA_TOKEN=$(python3 -c "import secrets;print(secrets.token_urlsafe(32))")
PYTHONPATH=src python3 -m memoria_segura   # 127.0.0.1:8765, banco memoria_segura.db
curl localhost:8765/health
curl -X POST localhost:8765/memoria -H "Authorization: Bearer $MEMORIA_SEGURA_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"cliente_ref":"cli-1","texto":"prefere azul","categoria":"preferencia","fonte":"usuario"}'
curl 'localhost:8765/memoria?cliente_ref=cli-1' -H "Authorization: Bearer $MEMORIA_SEGURA_TOKEN"
```

| Rota | O quê |
|---|---|
| `GET /health` | vivo + versão (sem auth, fora do rate limit) |
| `POST /memoria` | escrita filtrada → 201 ou 422 com motivo |
| `GET /memoria?cliente_ref=` | memória isolada do cliente |
| `POST /mcp/aprovar` | aprova ferramenta na allowlist pinada |
| `POST /mcp/verificar` | verifica descrição/schema/versão contra o pin |
| `GET /auditoria?limite=` | trilha de auditoria sem PII |

Docker: `docker build -t memoria-segura . && docker run -e MEMORIA_SEGURA_TOKEN=... -v ms-data:/data -p 8765:8765 memoria-segura`

## Limites honestos

- Loja e clientes **fictícios**; sem cliente real, sem produção.
- Filtro de instrução é por padrões (PT-BR) — pega o ataque conhecido,
  não é prova contra paráfrase criativa. A defesa forte é a arquitetural:
  regra só do sistema, isolamento, TTL, pin. O filtro é camada extra.
- SQLite em um processo/arquivo: aguenta loja pequena, não é banco
  distribuído nem busca vetorial. Escala horizontal pede Postgres + fila.
- API sem TLS próprio: em produção real, reverse proxy (Caddy/nginx)
  na frente terminando HTTPS. Token único compartilhado, sem usuários/
  papéis — próximo passo seria token por cliente com escopo.
- Sem backup/migração automatizados além do arquivo SQLite (WAL).
- Pin detecta mudança; aprovar a mudança continua sendo decisão humana.
- Autor: João Vitor Joukoski da Cruz, desenvolvedor júnior em formação
  (ADS), trilha AI/Agent Security. Pentest clássico: conceitual.

## Estrutura

```
src/memoria_segura/memory.py        # ASI06: proveniência, filtro, TTL, isolamento
src/memoria_segura/mcp_guard.py     # ASI04: allowlist, pin hash, rug pull
src/memoria_segura/storage.py       # SQLite WAL: registros, allowlist, auditoria
src/memoria_segura/api.py           # HTTP stdlib: auth, rate limit, validação
src/memoria_segura/observability.py # logs JSON sem PII
src/memoria_segura/__main__.py      # sobe o serviço (env, fail-closed)
scripts/eval_adversarial.py         # eval reproduzível → docs/resultados.json
tests/                              # 40 testes (unidade + storage + HTTP real)
Dockerfile                          # imagem slim, usuário não-root, healthcheck
docs/index.html                     # demo pública (GitHub Pages)
```
