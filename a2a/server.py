"""
A minimal A2A server: agent card, JSON-RPC endpoint, task store.

Built on the standard library rather than a web framework, and that is
deliberate. The orchestrator is LangGraph; these specialists share no
framework, no state and no code with it beyond the wire format. If the
two sides had a common base class, "cross-framework interoperability"
would be a claim the project does not actually demonstrate.

    GET  /.well-known/agent-card.json  -> the card (signed)
    POST /                             -> JSON-RPC 2.0
                                          message/send, tasks/get

Authentication is a shared bearer token per agent. Inside one
organisation that is normal; a public deployment would use OAuth2 as
the card's securitySchemes advertise. Saying which is which matters
more than implementing the larger one here.
"""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from a2a import protocol as P
from a2a.card import AgentCard, signed

MAX_BODY = 256 * 1024          # a delegation request is small; cap it


class A2AAgent:
    """Base class for a specialist.

    Subclasses implement handle(payload) -> (data, summary) and
    advertise skills through card(). Everything else -- transport,
    task lifecycle, auth -- is handled here.
    """

    agent_id: str = "specialist"
    name: str = "Specialist"
    description: str = ""
    version: str = "1.0.0"

    def __init__(self, secret: str, token: str) -> None:
        self._secret = secret
        self._token = token
        self._tasks: dict[str, P.Task] = {}
        self._lock = threading.Lock()
        self._bound_url = ""

    # ---- to implement ----------------------------------------------
    def skills(self) -> list:
        raise NotImplementedError

    def handle(self, payload: dict) -> tuple[dict, str]:
        """Do the work. Return (structured_data, one_line_summary)."""
        raise NotImplementedError

    # ---- card ------------------------------------------------------
    def card(self) -> AgentCard:
        c = AgentCard(
            name=self.name, description=self.description,
            url=self._bound_url or "http://127.0.0.1:0/",
            version=self.version,
            skills=self.skills(),
            provider={"organization": "pipeline-ops", "url": "https://example.com"},
            capabilities={"streaming": False, "pushNotifications": False,
                          "stateTransitionHistory": True},
        )
        return signed(c, self._secret)

    # ---- rpc -------------------------------------------------------
    def rpc(self, body: dict) -> dict:
        req_id = body.get("id")
        method = body.get("method")

        if body.get("jsonrpc") != "2.0" or not method:
            return P.rpc_error(req_id, P.INVALID_REQUEST, "not a JSON-RPC 2.0 request")

        if method == "message/send":
            return self._message_send(req_id, body.get("params") or {})
        if method == "tasks/get":
            return self._tasks_get(req_id, body.get("params") or {})
        return P.rpc_error(req_id, P.METHOD_NOT_FOUND, f"unknown method {method}")

    def _message_send(self, req_id: Any, params: dict) -> dict:
        msg = params.get("message") or {}
        payload = P.first_data(msg)
        if not payload:
            return P.rpc_error(req_id, P.INVALID_PARAMS,
                               "expected a data part in message.parts")

        context_id = msg.get("contextId") or P.new_id("ctx-")
        task = P.Task(id=P.new_id("task-"), context_id=context_id)
        task.history.append(msg)
        with self._lock:
            self._tasks[task.id] = task

        task.state = "working"
        try:
            data, summary = self.handle(payload)
            task.complete(data, summary)
        except Exception as exc:                        # noqa: BLE001
            # A specialist crashing must produce a failed TASK, not a
            # transport error. The caller then has a real answer to
            # reason about instead of an exception it will retry.
            task.fail(f"{type(exc).__name__}: {exc}")

        return P.rpc_result(req_id, task.to_dict())

    def _tasks_get(self, req_id: Any, params: dict) -> dict:
        task = self._tasks.get(params.get("id", ""))
        if task is None:
            return P.rpc_error(req_id, P.TASK_NOT_FOUND, "task not found")
        return P.rpc_result(req_id, task.to_dict())

    # ---- serving ---------------------------------------------------
    def serve(self, host: str = "127.0.0.1", port: int = 0
              ) -> tuple[ThreadingHTTPServer, str]:
        agent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _send(self, code: int, obj: Any) -> None:
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _authorised(self) -> bool:
                header = self.headers.get("Authorization", "")
                return header == f"Bearer {agent._token}"

            def do_GET(self) -> None:          # noqa: N802
                # The card is public: a caller must be able to read it
                # before it has decided whether to trust the agent.
                if self.path.rstrip("/") in ("/.well-known/agent-card.json",
                                             "/.well-known/agent.json"):
                    self._send(200, agent.card().to_dict())
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self) -> None:         # noqa: N802
                if not self._authorised():
                    self._send(401, P.rpc_error(None, P.UNAUTHENTICATED,
                                                "missing or invalid bearer token"))
                    return
                length = int(self.headers.get("Content-Length") or 0)
                if length > MAX_BODY:
                    self._send(413, P.rpc_error(None, P.INVALID_REQUEST,
                                                "request too large"))
                    return
                try:
                    body = json.loads(self.rfile.read(length) or b"{}")
                except json.JSONDecodeError:
                    self._send(400, P.rpc_error(None, P.PARSE_ERROR, "invalid JSON"))
                    return
                self._send(200, agent.rpc(body))

            def log_message(self, *args: Any) -> None:
                if os.environ.get("A2A_VERBOSE"):
                    super().log_message(*args)

        httpd = ThreadingHTTPServer((host, port), Handler)
        bound = f"http://{host}:{httpd.server_address[1]}/"
        agent._bound_url = bound
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        return httpd, bound
