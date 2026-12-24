"""Persistência SQLite (stdlib) para memória, allowlist MCP e auditoria.

Um único arquivo, WAL ligado, escrita serializada por lock: suficiente
para um processo. Não é banco distribuído — limite honesto no README.
"""
from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS registros (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cliente_ref TEXT NOT NULL,
    texto TEXT NOT NULL,
    categoria TEXT NOT NULL,
    fonte TEXT NOT NULL,
    criado_em REAL NOT NULL,
    expira_em REAL NOT NULL,
    hash_proveniencia TEXT NOT NULL,
    quarentena INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_registros_cliente ON registros(cliente_ref);
CREATE TABLE IF NOT EXISTS aprovadas (
    servidor TEXT NOT NULL,
    ferramenta TEXT NOT NULL,
    versao TEXT NOT NULL,
    hash_descricao TEXT NOT NULL,
    hash_schema TEXT NOT NULL,
    PRIMARY KEY (servidor, ferramenta)
);
CREATE TABLE IF NOT EXISTS auditoria (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    origem TEXT NOT NULL,
    evento TEXT NOT NULL,
    cliente_hash TEXT NOT NULL DEFAULT '',
    detalhe TEXT NOT NULL DEFAULT '',
    em REAL NOT NULL
);
"""


class SQLiteStore:
    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def fechar(self) -> None:
        with self._lock:
            self._conn.close()

    # -- registros de memória -------------------------------------------
    def inserir_registro(self, cliente_ref, texto, categoria, fonte,
                         criado_em, expira_em, hash_proveniencia) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO registros (cliente_ref, texto, categoria, fonte,"
                " criado_em, expira_em, hash_proveniencia) VALUES (?,?,?,?,?,?,?)",
                (cliente_ref, texto, categoria, fonte, criado_em, expira_em,
                 hash_proveniencia))
            self._conn.commit()
            return int(cur.lastrowid)

    def listar_registros(self) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(
                "SELECT * FROM registros ORDER BY id").fetchall()

    def marcar_quarentena(self, registro_id: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE registros SET quarentena=1 WHERE id=?", (registro_id,))
            self._conn.commit()

    def apagar_expirados(self, agora: float) -> int:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM registros WHERE expira_em <= ?", (agora,))
            self._conn.commit()
            return cur.rowcount

    # -- allowlist MCP ---------------------------------------------------
    def salvar_aprovada(self, servidor, ferramenta, versao,
                        hash_descricao, hash_schema) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO aprovadas VALUES (?,?,?,?,?)"
                " ON CONFLICT(servidor, ferramenta) DO UPDATE SET"
                " versao=excluded.versao, hash_descricao=excluded.hash_descricao,"
                " hash_schema=excluded.hash_schema",
                (servidor, ferramenta, versao, hash_descricao, hash_schema))
            self._conn.commit()

    def listar_aprovadas(self) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute("SELECT * FROM aprovadas").fetchall()

    def apagar_aprovada(self, servidor, ferramenta) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM aprovadas WHERE servidor=? AND ferramenta=?",
                (servidor, ferramenta))
            self._conn.commit()
            return cur.rowcount > 0

    # -- auditoria --------------------------------------------------------
    def auditar(self, origem, evento, cliente_hash, detalhe, em) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO auditoria (origem, evento, cliente_hash, detalhe, em)"
                " VALUES (?,?,?,?,?)",
                (origem, evento, cliente_hash, detalhe, em))
            self._conn.commit()

    def listar_auditoria(self, limite: int = 100) -> list[dict]:
        limite = max(1, min(int(limite), 500))
        with self._lock:
            rows = self._conn.execute(
                "SELECT origem, evento, cliente_hash, detalhe, em FROM auditoria"
                " ORDER BY id DESC LIMIT ?", (limite,)).fetchall()
        return [dict(r) for r in rows]
