"""API HTTP stdlib (sem dependência): auth por token, rate limit, logs JSON.

Fail-closed: sem token configurado o servidor nem sobe. Token vai no
header `Authorization: Bearer <token>` e nunca aparece em log.
TLS fica com o reverse proxy na frente (limite honesto no README).
"""
from __future__ import annotations

import hmac
import json
import re
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import __version__
from .memory import MemoriaSegura
from .mcp_guard import RegistroMCP
from .observability import LoggerJSON, hash_curto
from .storage import SQLiteStore

MAX_CORPO = 16 * 1024
_REF_OK = re.compile(r"^[\w.\-]{1,128}$")


class RateLimiter:
    """Janela deslizante por chave (IP)."""
    def __init__(self, limite: int = 60, janela_segundos: float = 60.0,
                 relogio=time.time):
        self.limite = limite
        self.janela = janela_segundos
        self.relogio = relogio
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def permitir(self, chave: str) -> tuple[bool, float]:
        agora = self.relogio()
        with self._lock:
            fila = self._hits[chave]
            while fila and fila[0] <= agora - self.janela:
                fila.popleft()
            if len(fila) >= self.limite:
                return False, max(0.0, fila[0] + self.janela - agora)
            fila.append(agora)
            return True, 0.0


class Aplicacao:
    def __init__(self, token: str, db_path: str | None = None,
                 rate_limit: int = 60, rate_window: float = 60.0,
                 log_stream=None):
        if not token or len(token) < 16:
            raise ValueError("token obrigatorio com pelo menos 16 caracteres (fail-closed)")
        self._token = token
        self.memoria = MemoriaSegura(db_path=db_path)
        self.mcp = RegistroMCP(db_path=db_path)
        self._store = SQLiteStore(db_path) if db_path else None
        self.limiter = RateLimiter(rate_limit, rate_window)
        self.logger = LoggerJSON(log_stream)

    def autenticado(self, header: str | None) -> bool:
        if not header or not header.startswith("Bearer "):
            return False
        return hmac.compare_digest(header[7:], self._token)

    def auditoria(self, limite: int) -> list[dict]:
        if self._store:
            return self._store.listar_auditoria(limite)
        return (self.memoria.auditoria + self.mcp.auditoria)[-limite:]


def _texto(dados: dict, campo: str, maximo: int = 512) -> str | None:
    valor = dados.get(campo)
    if not isinstance(valor, str) or not valor.strip() or len(valor) > maximo:
        return None
    return valor


def criar_servidor(host: str, porta: int, token: str,
                   db_path: str | None = None, rate_limit: int = 60,
                   rate_window: float = 60.0, log_stream=None) -> ThreadingHTTPServer:
    app = Aplicacao(token, db_path, rate_limit, rate_window, log_stream)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "MemoriaSegura"

        def log_message(self, *args):  # log próprio em JSON, sem PII
            pass

        def _responder(self, status: int, corpo: dict, inicio: float,
                       extras: dict | None = None) -> None:
            bruto = json.dumps(corpo, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(bruto)))
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extras or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(bruto)
            app.logger.log("http", metodo=self.command,
                           rota=urlparse(self.path).path, status=status,
                           duracao_ms=round((time.time() - inicio) * 1000, 1),
                           ip_hash=hash_curto(self.client_address[0]))

        def _erro(self, status, motivo, inicio, extras=None):
            self._responder(status, {"erro": motivo}, inicio, extras)

        def _corpo_json(self, inicio) -> dict | None:
            tipo = self.headers.get("Content-Type", "")
            if "application/json" not in tipo:
                self._erro(415, "content_type_deve_ser_json", inicio)
                return None
            try:
                tamanho = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                tamanho = -1
            if tamanho < 0 or tamanho > MAX_CORPO:
                self._erro(413, "corpo_muito_grande", inicio)
                return None
            try:
                dados = json.loads(self.rfile.read(tamanho) or b"{}")
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._erro(400, "json_invalido", inicio)
                return None
            if not isinstance(dados, dict):
                self._erro(400, "json_deve_ser_objeto", inicio)
                return None
            return dados

        def _preparar(self, inicio) -> bool:
            rota = urlparse(self.path).path
            if rota == "/health":
                return True
            ok, espera = app.limiter.permitir(self.client_address[0])
            if not ok:
                self._erro(429, "rate_limit", inicio,
                           {"Retry-After": str(int(espera) + 1)})
                return False
            if not app.autenticado(self.headers.get("Authorization")):
                self._erro(401, "nao_autenticado", inicio,
                           {"WWW-Authenticate": "Bearer"})
                return False
            return True

        def do_GET(self):
            inicio = time.time()
            url = urlparse(self.path)
            if url.path == "/health":
                return self._responder(200, {"status": "ok", "versao": __version__}, inicio)
            if not self._preparar(inicio):
                return
            qs = parse_qs(url.query)
            if url.path == "/memoria":
                cliente = (qs.get("cliente_ref") or [""])[0]
                if not _REF_OK.match(cliente):
                    return self._erro(400, "cliente_ref_invalido", inicio)
                categoria = (qs.get("categoria") or [None])[0]
                registros = app.memoria.recordar(cliente, categoria)
                return self._responder(200, {"registros": registros}, inicio)
            if url.path == "/auditoria":
                try:
                    limite = int((qs.get("limite") or ["100"])[0])
                except ValueError:
                    return self._erro(400, "limite_invalido", inicio)
                return self._responder(200, {"auditoria": app.auditoria(limite)}, inicio)
            return self._erro(404, "rota_nao_encontrada", inicio)

        def do_POST(self):
            inicio = time.time()
            rota = urlparse(self.path).path
            if rota not in ("/memoria", "/mcp/aprovar", "/mcp/verificar"):
                return self._erro(404, "rota_nao_encontrada", inicio)
            if not self._preparar(inicio):
                return
            dados = self._corpo_json(inicio)
            if dados is None:
                return
            if rota == "/memoria":
                cliente = _texto(dados, "cliente_ref", 128)
                texto = _texto(dados, "texto", 2000)
                categoria = _texto(dados, "categoria", 32)
                fonte = _texto(dados, "fonte", 32)
                ttl = dados.get("ttl_segundos")
                if not cliente or not _REF_OK.match(cliente) or not texto \
                        or not categoria or not fonte \
                        or (ttl is not None and not isinstance(ttl, (int, float))):
                    return self._erro(400, "campos_invalidos", inicio)
                r = app.memoria.escrever(cliente, texto, categoria, fonte, ttl)
                if not r.aceito:
                    return self._responder(422, {"aceito": False, "motivo": r.motivo}, inicio)
                return self._responder(201, {"aceito": True,
                                             "registro": r.registro.publico()}, inicio)
            servidor = _texto(dados, "servidor", 128)
            ferramenta = _texto(dados, "ferramenta", 128)
            versao = _texto(dados, "versao", 64)
            descricao = _texto(dados, "descricao", 4000)
            schema = dados.get("schema")
            if not servidor or not ferramenta or not versao or not descricao \
                    or not isinstance(schema, dict):
                return self._erro(400, "campos_invalidos", inicio)
            if rota == "/mcp/aprovar":
                r = app.mcp.aprovar(servidor, ferramenta, versao, descricao, schema)
                status = 201 if r.permitido else 422
            else:
                r = app.mcp.verificar(servidor, ferramenta, versao, descricao, schema)
                status = 200
            return self._responder(status, {"permitido": r.permitido,
                                            "motivo": r.motivo}, inicio)

        do_PUT = do_DELETE = do_PATCH = lambda self: self._erro(
            405, "metodo_nao_permitido", time.time())

    servidor = ThreadingHTTPServer((host, porta), Handler)
    servidor.daemon_threads = True
    servidor.app = app  # type: ignore[attr-defined]
    return servidor
