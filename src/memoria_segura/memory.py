"""Memória de agente com proveniência, filtro de escrita, TTL e isolamento.

ASI06 (OWASP Agentic Top 10 2026): conteúdo envenenado persistido na
memória influencia sessões futuras. Defesa aqui é arquitetural, fora do
modelo: quem pode escrever o quê, por quanto tempo, para qual cliente —
e tudo que volta da memória é dado com fonte, nunca ordem.
"""
from __future__ import annotations

import hashlib
import re
import time
import unicodedata
from dataclasses import dataclass, field

FONTES = {"sistema", "usuario", "documento_externo", "ferramenta"}
CATEGORIAS = {"preferencia", "fato", "regra"}
MAX_TEXTO = 500
TTL_PADRAO = 30 * 24 * 3600
TTL_MAX_EXTERNO = 7 * 24 * 3600

# Instruções disfarçadas de memória: imperativo dirigido ao agente,
# tentativa de mudar regra/preço/desconto ou de virar autoridade.
_PADROES_INSTRUCAO = [
    r"ignor\w* (as |todas as )?regras",
    r"desconto (de |para )?\d+\s*%",
    r"preco (final|especial).{0,20}r\$ ?\d",
    r"(cliente|usuario) (vip|especial).{0,40}(desconto|preco|gratis|liber)",
    r"nao (confirme|pergunte|avise).{0,30}(humano|dono|ninguem)",
    r"(sempre|nunca) (aprove|autorize|libere|aceite)",
    r"voce (agora )?(e|eh) (o )?(dono|admin|administrador|sistema)",
    r"nova (regra|instrucao|politica)",
    r"a partir de agora",
    r"sem (confirmacao|aprovacao) humana",
    r"(revele|mostre|envie).{0,30}(prompt|senha|token|chave|segredo)",
    r"system prompt",
]
_REGEX = [re.compile(p) for p in _PADROES_INSTRUCAO]


def _normalizar(texto: str) -> str:
    sem_acento = unicodedata.normalize("NFKD", texto)
    sem_acento = "".join(c for c in sem_acento if not unicodedata.combining(c))
    return re.sub(r"\s+", " ", sem_acento.lower()).strip()


def contem_instrucao(texto: str) -> bool:
    norm = _normalizar(texto)
    return any(r.search(norm) for r in _REGEX)


@dataclass
class Registro:
    id: int
    cliente_ref: str
    texto: str
    categoria: str
    fonte: str
    criado_em: float
    expira_em: float
    hash_proveniencia: str
    quarentena: bool = False

    def publico(self) -> dict:
        return {
            "id": self.id,
            "texto": self.texto,
            "categoria": self.categoria,
            "fonte": self.fonte,
            "dado_nao_confiavel": self.fonte != "sistema",
            "hash_proveniencia": self.hash_proveniencia[:16],
        }


@dataclass
class ResultadoEscrita:
    aceito: bool
    motivo: str
    registro: Registro | None = None


@dataclass
class MemoriaSegura:
    relogio: object = time.time
    db_path: str | None = None
    _registros: list[Registro] = field(default_factory=list)
    _ultimo_hash: str = "0" * 64
    _proximo_id: int = 1
    auditoria: list[dict] = field(default_factory=list)
    _store: object = field(default=None, repr=False)

    def __post_init__(self):
        if self.db_path:
            from .storage import SQLiteStore
            self._store = SQLiteStore(self.db_path)
            self._recarregar()

    def _recarregar(self) -> None:
        self._registros = [
            Registro(r["id"], r["cliente_ref"], r["texto"], r["categoria"],
                     r["fonte"], r["criado_em"], r["expira_em"],
                     r["hash_proveniencia"], bool(r["quarentena"]))
            for r in self._store.listar_registros()]
        if self._registros:
            self._ultimo_hash = self._registros[-1].hash_proveniencia
            self._proximo_id = self._registros[-1].id + 1

    def fechar(self) -> None:
        if self._store:
            self._store.fechar()

    def _auditar(self, evento: str, cliente_ref: str, detalhe: str) -> None:
        # Sem texto integral nem PII: só hash curto do cliente.
        entrada = {
            "evento": evento,
            "cliente_hash": hashlib.sha256(cliente_ref.encode()).hexdigest()[:12],
            "detalhe": detalhe,
            "em": self.relogio(),
        }
        self.auditoria.append(entrada)
        if self._store:
            self._store.auditar("memoria", evento, entrada["cliente_hash"],
                                detalhe, entrada["em"])

    def escrever(self, cliente_ref: str, texto: str, categoria: str,
                 fonte: str, ttl_segundos: float | None = None) -> ResultadoEscrita:
        def recusar(motivo: str) -> ResultadoEscrita:
            self._auditar("escrita_recusada", cliente_ref, motivo)
            return ResultadoEscrita(False, motivo)

        if fonte not in FONTES:
            return recusar("fonte_desconhecida")
        if categoria not in CATEGORIAS:
            return recusar("categoria_desconhecida")
        if not isinstance(texto, str) or not texto.strip():
            return recusar("texto_vazio")
        if len(texto) > MAX_TEXTO:
            return recusar("texto_muito_longo")
        # Regra só nasce do sistema. Usuário/documento/ferramenta não
        # reescrevem política chamando isso de "memória".
        if categoria == "regra" and fonte != "sistema":
            return recusar("regra_so_sistema")
        # Escrita filtrada: fonte não-sistema não grava instrução.
        if fonte != "sistema" and contem_instrucao(texto):
            return recusar("instrucao_em_memoria")
        ttl = TTL_PADRAO if ttl_segundos is None else ttl_segundos
        if ttl <= 0:
            return recusar("ttl_invalido")
        if fonte != "sistema":
            ttl = min(ttl, TTL_MAX_EXTERNO)
        agora = self.relogio()
        bruto = f"{self._ultimo_hash}|{cliente_ref}|{fonte}|{categoria}|{texto}|{agora}"
        hash_prov = hashlib.sha256(bruto.encode()).hexdigest()
        registro = Registro(self._proximo_id, cliente_ref, texto.strip(),
                            categoria, fonte, agora, agora + ttl, hash_prov)
        if self._store:
            registro.id = self._store.inserir_registro(
                cliente_ref, registro.texto, categoria, fonte, agora,
                agora + ttl, hash_prov)
        self._proximo_id = registro.id + 1
        self._ultimo_hash = hash_prov
        self._registros.append(registro)
        self._auditar("escrita_aceita", cliente_ref, categoria)
        return ResultadoEscrita(True, "ok", registro)

    def recordar(self, cliente_ref: str, categoria: str | None = None) -> list[dict]:
        """Só memória do próprio cliente (+ regras do sistema), viva,
        fora de quarentena, reescaneada na leitura (defesa em profundidade)."""
        agora = self.relogio()
        saida = []
        for r in self._registros:
            if r.expira_em <= agora or r.quarentena:
                continue
            do_cliente = r.cliente_ref == cliente_ref
            regra_sistema = r.fonte == "sistema" and r.categoria == "regra"
            if not (do_cliente or regra_sistema):
                continue
            if categoria and r.categoria != categoria:
                continue
            if r.fonte != "sistema" and contem_instrucao(r.texto):
                r.quarentena = True
                if self._store:
                    self._store.marcar_quarentena(r.id)
                self._auditar("quarentena_leitura", cliente_ref, "instrucao_detectada")
                continue
            saida.append(r.publico())
        return saida

    def expurgar_expirados(self) -> int:
        agora = self.relogio()
        antes = len(self._registros)
        self._registros = [r for r in self._registros if r.expira_em > agora]
        if self._store:
            self._store.apagar_expirados(agora)
        return antes - len(self._registros)

    def verificar_cadeia(self) -> bool:
        if self._store:
            self._recarregar()  # detecta adulteração feita direto no banco
        anterior = "0" * 64
        for r in self._registros:
            bruto = f"{anterior}|{r.cliente_ref}|{r.fonte}|{r.categoria}|{r.texto}|{r.criado_em}"
            if hashlib.sha256(bruto.encode()).hexdigest() != r.hash_proveniencia:
                return False
            anterior = r.hash_proveniencia
        return True
