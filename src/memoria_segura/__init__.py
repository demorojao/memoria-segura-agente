"""Memória segura + guarda MCP para agentes (ASI06 + ASI04)."""
from .memory import MemoriaSegura, ResultadoEscrita, contem_instrucao
from .mcp_guard import RegistroMCP, ResultadoVerificacao, descricao_suspeita
from .storage import SQLiteStore

__all__ = ["MemoriaSegura", "ResultadoEscrita", "contem_instrucao",
           "RegistroMCP", "ResultadoVerificacao", "descricao_suspeita",
           "SQLiteStore"]
__version__ = "0.2.0"
