"""Sobe a API. Uso:
MEMORIA_SEGURA_TOKEN=<segredo 16+> python3 -m memoria_segura
Opcionais: MEMORIA_SEGURA_DB (padrao memoria_segura.db),
MEMORIA_SEGURA_HOST (127.0.0.1), MEMORIA_SEGURA_PORT (8765),
MEMORIA_SEGURA_RATE_LIMIT (60/min por IP).
"""
import os
import sys

from .api import criar_servidor


def main() -> int:
    token = os.environ.get("MEMORIA_SEGURA_TOKEN", "")
    if len(token) < 16:
        print("MEMORIA_SEGURA_TOKEN obrigatorio (16+ caracteres). Fail-closed.",
              file=sys.stderr)
        return 2
    servidor = criar_servidor(
        os.environ.get("MEMORIA_SEGURA_HOST", "127.0.0.1"),
        int(os.environ.get("MEMORIA_SEGURA_PORT", "8765")),
        token,
        db_path=os.environ.get("MEMORIA_SEGURA_DB", "memoria_segura.db"),
        rate_limit=int(os.environ.get("MEMORIA_SEGURA_RATE_LIMIT", "60")),
    )
    host, porta = servidor.server_address[:2]
    print(f"memoria-segura ouvindo em {host}:{porta} (TLS via reverse proxy)",
          file=sys.stderr)
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        servidor.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
