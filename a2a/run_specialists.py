"""
Run the specialist agents as standalone services.

    python -m a2a.run_specialists --schema-port 8801 --impact-port 8802

In a real deployment these are separate repositories owned by separate
teams, deployed independently, and the orchestrator reaches them by URL.
Running both from one entrypoint is a convenience for local development
and docker-compose, not a statement about how they should be operated.
"""

from __future__ import annotations

import argparse
import signal
import sys
import time

from a2a import registry
from a2a.specialists.impact_analyst import ImpactAnalyst
from a2a.specialists.schema_analyst import SchemaAnalyst


def main() -> None:
    ap = argparse.ArgumentParser(description="run A2A specialist agents")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--schema-port", type=int, default=8801)
    ap.add_argument("--impact-port", type=int, default=8802)
    args = ap.parse_args()
    from warehouse import settings
    settings.enforce("a2a specialists")

    if registry.using_dev_credentials():
        print("WARNING: using development A2A credentials. Set A2A_SECRET "
              "and A2A_TOKEN (or the per-agent variants) before exposing "
              "these services to anything.", file=sys.stderr)

    servers = []
    for cls, port in ((SchemaAnalyst, args.schema_port),
                      (ImpactAnalyst, args.impact_port)):
        agent = cls(secret=registry._secret(cls.agent_id),
                    token=registry._token(cls.agent_id))
        httpd, url = agent.serve(args.host, port)
        servers.append(httpd)
        print(f"{cls.agent_id:<16} {url}")
        print(f"{'':16} card: {url}.well-known/agent-card.json")

    print("\nexport these for the orchestrator:")
    print(f"  A2A_SCHEMA_ANALYST_URL=http://{args.host}:{args.schema_port}/")
    print(f"  A2A_IMPACT_ANALYST_URL=http://{args.host}:{args.impact_port}/")

    def stop(*_):
        for s in servers:
            s.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
