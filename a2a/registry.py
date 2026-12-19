"""
Which remote agents this orchestrator trusts, and on what terms.

Trust is configuration, never discovery. The orchestrator will not
delegate to an agent it meets at runtime, however convincing that
agent's card is -- an agent that can introduce itself can introduce
itself as anything.

Secrets come from the environment. The defaults below exist so tests
and `make demo` run out of the box, and the loader says so loudly when
they are in use: a development default silently reaching production is
a classic way to ship an authentication bypass.
"""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass

from a2a.client import A2AClient, RemoteAgent
from warehouse import settings

DEV_SECRET = "dev-only-shared-secret-change-me"
DEV_TOKEN = "dev-only-bearer-token-change-me"


# settings.get also reads NAME_FILE, so the secrets can be mounted files.
def _secret(agent_id: str) -> str:
    env = f"A2A_{agent_id.upper().replace('-', '_')}_SECRET"
    return settings.get(env) or settings.get("A2A_SECRET") or DEV_SECRET


def _token(agent_id: str) -> str:
    env = f"A2A_{agent_id.upper().replace('-', '_')}_TOKEN"
    return settings.get(env) or settings.get("A2A_TOKEN") or DEV_TOKEN


def using_dev_credentials() -> bool:
    return _secret("schema-analyst") == DEV_SECRET


@dataclass
class Registry:
    """Remote agents, keyed by the skill the orchestrator needs."""
    agents: dict[str, RemoteAgent]
    client: A2AClient

    def for_skill(self, skill: str) -> RemoteAgent | None:
        for a in self.agents.values():
            if a.required_skill == skill:
                return a
        return None


_lock = threading.Lock()
_registry: Registry | None = None


def configure(urls: dict[str, str]) -> Registry:
    """Register remote agents by id -> base URL."""
    global _registry
    agents = {}
    specs = {
        "schema-analyst": "analyse_schema_change",
        "impact-analyst": "assess_business_impact",
    }
    for agent_id, url in urls.items():
        skill = specs.get(agent_id)
        if skill is None:
            continue
        agents[agent_id] = RemoteAgent(
            agent_id=agent_id, base_url=url, token=_token(agent_id),
            secret=_secret(agent_id), required_skill=skill)
    with _lock:
        _registry = Registry(agents=agents, client=A2AClient())
    return _registry


def configure_from_env() -> Registry | None:
    """Read A2A_SCHEMA_ANALYST_URL / A2A_IMPACT_ANALYST_URL."""
    urls = {}
    if os.environ.get("A2A_SCHEMA_ANALYST_URL"):
        urls["schema-analyst"] = os.environ["A2A_SCHEMA_ANALYST_URL"]
    if os.environ.get("A2A_IMPACT_ANALYST_URL"):
        urls["impact-analyst"] = os.environ["A2A_IMPACT_ANALYST_URL"]
    return configure(urls) if urls else None


def current() -> Registry | None:
    with _lock:
        return _registry


def reset() -> None:
    global _registry
    with _lock:
        _registry = None


# ---------------------------------------------------------------------

def start_local_specialists() -> tuple[Registry, list]:
    """Start both specialists in-process and register them.

    Used by tests, the demo and single-machine runs. In a real
    deployment they are separate services owned by separate teams and
    this function does not exist -- which is the whole point, so it is
    kept out of the orchestrator's import path.
    """
    from a2a.specialists.impact_analyst import ImpactAnalyst
    from a2a.specialists.schema_analyst import SchemaAnalyst

    servers, urls = [], {}
    for cls in (SchemaAnalyst, ImpactAnalyst):
        agent = cls(secret=_secret(cls.agent_id), token=_token(cls.agent_id))
        httpd, url = agent.serve()
        servers.append(httpd)
        urls[cls.agent_id] = url
    return configure(urls), servers


def stop_local_specialists(servers: list) -> None:
    for s in servers:
        try:
            s.shutdown()
            s.server_close()
        except Exception:
            pass
