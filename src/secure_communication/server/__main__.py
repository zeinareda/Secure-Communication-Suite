"""Run the localhost HTTPS API with python -m secure_communication.server."""

import argparse
from pathlib import Path

import uvicorn

from .app import create_app


def create_https_server(database_path: Path, tls_dir: Path, port: int) -> uvicorn.Server:
    config = uvicorn.Config(
        create_app(database_path), host="127.0.0.1", port=port,
        ssl_certfile=str(tls_dir / "server.pem"), ssl_keyfile=str(tls_dir / "server.key"),
        proxy_headers=False, ws="none",
    )
    return uvicorn.Server(config)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=Path("local/inbox.db"))
    parser.add_argument("--tls-dir", type=Path, default=Path("local/tls"))
    parser.add_argument("--port", type=int, default=8443)
    args = parser.parse_args()
    create_https_server(args.database, args.tls_dir, args.port).run()
