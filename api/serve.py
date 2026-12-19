"""
Serve the API.

    python -m api.serve                  # http://127.0.0.1:8000/docs
    python -m api.worker                 # in a second terminal: runs the jobs

It serves plain HTTP. Anywhere but a laptop, put a TLS proxy in front:
passwords and session tokens cross this connection.
"""

from __future__ import annotations

import argparse

import uvicorn

from warehouse import settings


def enforce() -> None:
    settings.enforce("api", roles=("api", "approver"), forbidden=("investigator", "executor"),
                     base=False, a2a=False)


def main() -> None:
    ap = argparse.ArgumentParser(description="serve the HTTP API")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()
    enforce()
    uvicorn.run("api.app:create_app", factory=True, host=args.host, port=args.port,
                server_header=False, timeout_graceful_shutdown=5)


if __name__ == "__main__":
    main()
