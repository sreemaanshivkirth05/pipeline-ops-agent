"""
Agent Cards: how one agent discovers and verifies another.

An Agent Card is the document a remote agent publishes at
/.well-known/agent-card.json describing who it is and what it can do.
It is the discovery half of A2A.

SIGNING, AND WHY THE TRUST DIRECTION MATTERS
--------------------------------------------
A card tells you what an agent claims. Signing tells you the claim came
from the party you expect. The subtlety is where the key comes from: if
the card carries its own verification key, signing proves nothing -- an
impostor signs its own forgery and the signature checks out.

So keys live in the CLIENT's configuration (a2a/registry.py), keyed by
agent id. The card is verified against a key the caller already had.
That is the same reason certificate pinning exists.

This uses detached HMAC-SHA256 rather than full JWS. HMAC is symmetric,
so it authenticates a pre-shared relationship, not a public identity --
fine for services inside one organisation, wrong for a public agent
marketplace, where JWS with a published JWKS is the real answer. The
shape of the problem is identical and the code is honest about the
difference.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import asdict, dataclass, field
from typing import Any

SIGNATURE_FIELD = "signature"


@dataclass
class Skill:
    """One capability an agent advertises."""
    id: str
    name: str
    description: str
    tags: list[str] = field(default_factory=list)
    input_modes: list[str] = field(default_factory=lambda: ["application/json"])
    output_modes: list[str] = field(default_factory=lambda: ["application/json"])
    examples: list[str] = field(default_factory=list)


@dataclass
class AgentCard:
    """What an agent publishes about itself.

    Field names follow the A2A card shape closely enough to be
    recognisable, without pretending to be a complete implementation of
    the specification.
    """
    name: str
    description: str
    url: str
    version: str
    protocol_version: str = "0.3.0"
    preferred_transport: str = "JSONRPC"
    capabilities: dict[str, Any] = field(
        default_factory=lambda: {"streaming": False, "pushNotifications": False})
    default_input_modes: list[str] = field(
        default_factory=lambda: ["application/json"])
    default_output_modes: list[str] = field(
        default_factory=lambda: ["application/json"])
    skills: list[Skill] = field(default_factory=list)
    provider: dict[str, str] = field(default_factory=dict)
    signature: str | None = None

    def to_dict(self, *, include_signature: bool = True) -> dict:
        d = asdict(self)
        if not include_signature:
            d.pop(SIGNATURE_FIELD, None)
        elif d.get(SIGNATURE_FIELD) is None:
            d.pop(SIGNATURE_FIELD, None)
        return d

    @classmethod
    def from_dict(cls, data: dict) -> AgentCard:
        skills = [Skill(**s) for s in data.get("skills", [])]
        known = {f for f in cls.__dataclass_fields__}
        payload = {k: v for k, v in data.items() if k in known}
        payload["skills"] = skills
        return cls(**payload)


# ---------------------------------------------------------------------
#  Signing
# ---------------------------------------------------------------------

def canonical(card: AgentCard) -> bytes:
    """Byte form that signer and verifier must agree on exactly.

    sort_keys and a fixed separator matter: a signature over
    non-canonical JSON breaks whenever a dict happens to iterate in a
    different order, which is the kind of bug that only appears in
    production.
    """
    return json.dumps(card.to_dict(include_signature=False),
                      sort_keys=True, separators=(",", ":")).encode()


def sign(card: AgentCard, secret: str) -> str:
    return hmac.new(secret.encode(), canonical(card), hashlib.sha256).hexdigest()


def verify(card: AgentCard, secret: str) -> bool:
    """Constant-time comparison, so timing cannot leak the signature."""
    if not card.signature:
        return False
    return hmac.compare_digest(card.signature, sign(card, secret))


def signed(card: AgentCard, secret: str) -> AgentCard:
    card.signature = sign(card, secret)
    return card
