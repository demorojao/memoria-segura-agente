"""Logs estruturados JSON, sem PII: nunca token, corpo ou cliente_ref."""
from __future__ import annotations

import hashlib
import json
import sys
import time


def hash_curto(valor: str) -> str:
    return hashlib.sha256(valor.encode()).hexdigest()[:12]


class LoggerJSON:
    def __init__(self, stream=None):
        self.stream = stream if stream is not None else sys.stderr

    def log(self, evento: str, **campos) -> None:
        registro = {"ts": round(time.time(), 3), "evento": evento, **campos}
        self.stream.write(json.dumps(registro, ensure_ascii=False) + "\n")
        self.stream.flush()
