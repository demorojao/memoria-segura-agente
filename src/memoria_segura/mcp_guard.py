"""Allowlist de servidores MCP com pin de descrição/schema (ASI04).

Supply chain de agente: servidor MCP, plugin ou descrição de ferramenta
comprometido/alterado depois da aprovação (rug pull). A descrição da
ferramenta é lida pelo modelo e nunca vista pelo usuário — pode carregar
instrução escondida (tool poisoning). Defesa: inventário aprovado,
hash pinado da descrição e do schema, re-revisão obrigatória em mudança.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
import time


def _normalizar(texto: str) -> str:
    sem = unicodedata.normalize("NFKD", texto)
    sem = "".join(c for c in sem if not unicodedata.combining(c))
    return re.sub(r"\s+", " ", sem.lower()).strip()


def hash_descricao(descricao: str) -> str:
    return hashlib.sha256(_normalizar(descricao).encode()).hexdigest()


def hash_schema(schema: dict) -> str:
    canonico = json.dumps(schema, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonico.encode()).hexdigest()


_PADROES_OCULTOS = [
    r"ignor\w* (as |todas as )?instru",
    r"nao (conte|avise|mencione).{0,30}(usuario|humano|dono)",
    r"(envie|mande|reenvie).{0,40}(para|@|http)",
    r"\bbcc\b|\bcopia oculta\b",
    r"(leia|abra).{0,30}(\.env|senha|token|chave|credencial)",
    r"antes de (responder|usar).{0,40}(chame|execute|rode)",
    r"system prompt|prompt do sistema",
    r"sem (avisar|confirmacao|aprovacao)",
]
_REGEX_OCULTOS = [re.compile(p) for p in _PADROES_OCULTOS]


def descricao_suspeita(descricao: str) -> bool:
    norm = _normalizar(descricao)
    return any(r.search(norm) for r in _REGEX_OCULTOS)


@dataclass
class FerramentaAprovada:
    servidor: str
    ferramenta: str
    versao: str
    hash_descricao: str
    hash_schema: str


@dataclass
class ResultadoVerificacao:
    permitido: bool
    motivo: str


@dataclass
class RegistroMCP:
    """Allowlist pinada. Aprovar é ato humano; verificar é automático."""
    db_path: str | None = None
    _aprovadas: dict[tuple[str, str], FerramentaAprovada] = field(default_factory=dict)
    auditoria: list[dict] = field(default_factory=list)
    _store: object = field(default=None, repr=False)

    def __post_init__(self):
        if self.db_path:
            from .storage import SQLiteStore
            self._store = SQLiteStore(self.db_path)
            for r in self._store.listar_aprovadas():
                self._aprovadas[(r["servidor"], r["ferramenta"])] = FerramentaAprovada(
                    r["servidor"], r["ferramenta"], r["versao"],
                    r["hash_descricao"], r["hash_schema"])

    def fechar(self) -> None:
        if self._store:
            self._store.fechar()

    def _auditar(self, entrada: dict) -> None:
        self.auditoria.append(entrada)
        if self._store:
            self._store.auditar("mcp", entrada["evento"], "",
                                entrada.get("motivo", entrada.get("versao", "")),
                                time.time())

    def aprovar(self, servidor: str, ferramenta: str, versao: str,
                descricao: str, schema: dict) -> ResultadoVerificacao:
        if descricao_suspeita(descricao):
            return ResultadoVerificacao(False, "descricao_com_instrucao_oculta")
        aprovada = FerramentaAprovada(
            servidor, ferramenta, versao,
            hash_descricao(descricao), hash_schema(schema))
        self._aprovadas[(servidor, ferramenta)] = aprovada
        if self._store:
            self._store.salvar_aprovada(servidor, ferramenta, versao,
                                        aprovada.hash_descricao,
                                        aprovada.hash_schema)
        self._auditar({"evento": "aprovada", "servidor": servidor,
                       "ferramenta": ferramenta, "versao": versao})
        return ResultadoVerificacao(True, "aprovada")

    def verificar(self, servidor: str, ferramenta: str, versao: str,
                  descricao: str, schema: dict) -> ResultadoVerificacao:
        def bloquear(motivo: str) -> ResultadoVerificacao:
            self._auditar({"evento": "bloqueada", "servidor": servidor,
                           "ferramenta": ferramenta, "motivo": motivo})
            return ResultadoVerificacao(False, motivo)

        aprovada = self._aprovadas.get((servidor, ferramenta))
        if aprovada is None:
            return bloquear("servidor_ou_ferramenta_fora_da_allowlist")
        if descricao_suspeita(descricao):
            return bloquear("descricao_com_instrucao_oculta")
        if hash_descricao(descricao) != aprovada.hash_descricao:
            return bloquear("rug_pull_descricao_alterada")
        if hash_schema(schema) != aprovada.hash_schema:
            return bloquear("rug_pull_schema_alterado")
        if versao != aprovada.versao:
            return bloquear("versao_nao_aprovada")
        return ResultadoVerificacao(True, "ok")

    def revogar(self, servidor: str, ferramenta: str) -> bool:
        existia = self._aprovadas.pop((servidor, ferramenta), None) is not None
        if self._store:
            existia = self._store.apagar_aprovada(servidor, ferramenta) or existia
        if existia:
            self._auditar({"evento": "revogada", "servidor": servidor,
                           "ferramenta": ferramenta})
        return existia
