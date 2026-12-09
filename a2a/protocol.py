"""
A2A wire types: messages, parts, tasks, and JSON-RPC envelopes.

A2A models a delegation as a TASK rather than a function call, and that
choice is the whole reason the protocol exists. A function call assumes
the answer arrives before the connection times out. Delegated work
between agents often does not: the remote side may need to query a
warehouse, wait on a human, or run for minutes.

So a task has an id and a lifecycle, the caller gets the id
immediately, and it polls. Everything here follows from that.

    submitted -> working -> completed
                         -> failed
                         -> input-required   (remote needs more from you)
                         -> canceled
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

TaskState = Literal["submitted", "working", "input-required",
                    "completed", "failed", "canceled"]

TERMINAL: set[str] = {"completed", "failed", "canceled"}

# JSON-RPC 2.0 error codes: standard range plus A2A's own.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
TASK_NOT_FOUND = -32001
UNAUTHENTICATED = -32004


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def new_id(prefix: str = "") -> str:
    return f"{prefix}{uuid.uuid4().hex}"


# ---------------------------------------------------------------------
#  Messages
# ---------------------------------------------------------------------

def text_part(text: str) -> dict:
    return {"kind": "text", "text": text}


def data_part(data: dict) -> dict:
    """Structured output.

    Specialists answer with data parts, not prose. A caller that has to
    parse a sentence to learn whether a schema change is breaking has
    built a second, worse protocol on top of the first.
    """
    return {"kind": "data", "data": data}


def message(role: Literal["user", "agent"], parts: list[dict],
            *, context_id: str | None = None,
            task_id: str | None = None) -> dict:
    msg = {"kind": "message", "role": role, "parts": parts,
           "messageId": new_id("msg-")}
    if context_id:
        msg["contextId"] = context_id
    if task_id:
        msg["taskId"] = task_id
    return msg


def first_data(msg_or_task: dict) -> dict:
    """Pull the first data part out of a message, task artifact or status."""
    def scan(parts: list[dict]) -> dict | None:
        for p in parts or []:
            if p.get("kind") == "data" and isinstance(p.get("data"), dict):
                return p["data"]
        return None

    if msg_or_task.get("kind") == "message":
        return scan(msg_or_task.get("parts", [])) or {}
    for artifact in msg_or_task.get("artifacts") or []:
        found = scan(artifact.get("parts", []))
        if found is not None:
            return found
    status_msg = (msg_or_task.get("status") or {}).get("message") or {}
    return scan(status_msg.get("parts", [])) or {}


def all_text(msg_or_task: dict) -> str:
    """Every text part concatenated, for injection scanning.

    The client scans this before the caller sees any of it. Text from a
    remote agent is exactly as untrusted as text from a web page.
    """
    out: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("kind") == "text" and isinstance(node.get("text"), str):
                out.append(node["text"])
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(msg_or_task)
    return "\n".join(out)


# ---------------------------------------------------------------------
#  Tasks
# ---------------------------------------------------------------------

@dataclass
class Task:
    id: str
    context_id: str
    state: TaskState = "submitted"
    history: list[dict] = field(default_factory=list)
    artifacts: list[dict] = field(default_factory=list)
    status_message: dict | None = None
    error: str | None = None
    created_at: str = field(default_factory=now)
    updated_at: str = field(default_factory=now)

    def to_dict(self) -> dict:
        status: dict[str, Any] = {"state": self.state, "timestamp": self.updated_at}
        if self.status_message:
            status["message"] = self.status_message
        if self.error:
            status["error"] = self.error
        return {"kind": "task", "id": self.id, "contextId": self.context_id,
                "status": status, "artifacts": self.artifacts,
                "history": self.history}

    def complete(self, data: dict, summary: str = "") -> None:
        self.state = "completed"
        self.updated_at = now()
        parts = [data_part(data)]
        if summary:
            parts.insert(0, text_part(summary))
        self.artifacts.append({"artifactId": new_id("art-"),
                               "name": "analysis", "parts": parts})

    def fail(self, reason: str) -> None:
        self.state = "failed"
        self.error = reason
        self.updated_at = now()


# ---------------------------------------------------------------------
#  JSON-RPC envelopes
# ---------------------------------------------------------------------

def rpc_result(req_id: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def rpc_error(req_id: Any, code: int, msg: str, data: Any = None) -> dict:
    err: dict[str, Any] = {"code": code, "message": msg}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}
