"""A live operator console: watch the agent work, then approve or reject.

    python -m ops.live --scenario upstream_cascade
    open http://127.0.0.1:8900

What this is for
----------------
The recorded replay in docs/replay/ shows what the agent did. This shows it
happening, and then hands the decision to a person -- which is the half of the
system that the transcripts cannot demonstrate, because the interesting claim
is not "the agent proposed a fix" but "the agent could not apply it".

Why the approval here is real
-----------------------------
It would be easy, and worthless, to wire the Approve button to a flag. This
one goes through exactly the path ops/approve.py uses:

  1. the approver must exist in ops.approvers and be active
  2. ops.approvers.max_risk must cover the action's risk_level
  3. ops.record_action_event appends to the hash-chained event log, and
     re-checks the approver's authority *in SQL* while doing it
  4. only then is the graph resumed

Step 3 is why the button cannot lie. Even if this file skipped its own check,
the database would refuse the event. And resuming the graph is not itself
permission: node_execute re-reads approval_status from the database before it
executes anything, so a forged resume signal wakes the graph into a refusal.

The approver picker is deliberately populated with people of differing
authority, because the refusal is the thing worth seeing. Pick someone whose
max_risk is below the action's risk_level and the console shows the database
turning them down.

There is deliberately no MCP tool for approving, here or anywhere. The agent
cannot reach this surface; it is for humans only.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import pathlib
import queue
import threading
import traceback
import uuid
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from agent.graph import build_graph, postgres_checkpointer
from agent.state import new_state
from ops import approve as approve_cli
from warehouse import db, failures

PAGE = pathlib.Path(__file__).resolve().parent / "live.html"

# One entry per run started in this process. Bounded by hand rather than by a
# cache: this is a demo console, not a service, and an unbounded dict of live
# graph handles is a memory leak with extra steps.
RUNS: dict[str, Run] = {}
MAX_RUNS = 20
_LOCK = threading.Lock()


class Run:
    """One agent run, streamed to a browser."""

    def __init__(self, scenario_id: str):
        self.id = uuid.uuid4().hex[:12]
        self.scenario_id = scenario_id
        self.thread_id = uuid.uuid4().hex[:12]
        self.events: queue.Queue[dict] = queue.Queue()
        self.action: dict | None = None
        self.decided = threading.Event()
        self.decision: dict | None = None
        self.finished = False

    def emit(self, kind: str, **payload: Any) -> None:
        self.events.put({"kind": kind, **payload})


def _summarise(value: Any, limit: int = 220) -> Any:
    """Tool results are hundreds of rows; a console needs the shape, not the data."""
    if isinstance(value, dict):
        out = {}
        for k, v in list(value.items())[:8]:
            if isinstance(v, (list, tuple)):
                out[k] = f"[{len(v)} items]"
            elif isinstance(v, dict):
                out[k] = f"{{{len(v)} keys}}"
            else:
                out[k] = str(v)[:limit]
        return out
    if isinstance(value, (list, tuple)):
        return f"[{len(value)} items]"
    return str(value)[:limit]


def _drive(run: Run, logical_date: date) -> None:
    """Run the graph to the approval interrupt, wait for a human, then resume.

    Runs on its own thread. Every exception is reported to the browser rather
    than printed to a terminal nobody is watching.
    """
    cm = None
    try:
        scenario = failures.inject(
            run.scenario_id, logical_date, logical_date - timedelta(days=90)
        )
        run.emit(
            "scenario",
            id=scenario.id,
            title=scenario.title,
            paged=scenario.paged_pipeline,
            expected_root_cause=scenario.root_cause,
            expected_origin=scenario.root_cause_pipeline,
            teaches=scenario.teaches,
        )

        # The durable checkpointer, not InMemorySaver: the whole point of this
        # screen is the gap between proposing and approving, and in production
        # that gap outlives the process.
        saver, cm = postgres_checkpointer()
        graph = build_graph(saver)
        config = {"configurable": {"thread_id": run.thread_id}}
        state = new_state(logical_date.isoformat(), run.scenario_id)

        _stream(run, graph, state, config)

        if run.action is None:
            run.emit("done", outcome="closed without a proposal")
            return

        run.emit("awaiting_approval", action=run.action)
        run.decided.wait()  # blocks until /api/decide is called

        d = run.decision or {}
        if not d.get("approved"):
            run.emit("done", outcome=f"rejected by {d.get('username', 'operator')}")
            return

        from langgraph.types import Command

        _stream(run, graph, Command(resume=d), config)
        run.emit("done", outcome="executed")

    except Exception as exc:
        run.emit(
            "error",
            message=f"{type(exc).__name__}: {exc}",
            traceback=traceback.format_exc()[-1200:],
        )
    finally:
        run.finished = True
        run.emit("eof")
        if cm is not None:
            # Teardown must not mask whatever actually went wrong above.
            with contextlib.suppress(Exception):
                cm.__exit__(None, None, None)


def _stream(run: Run, graph, payload, config) -> None:
    """Push one event per graph node as it completes."""
    for chunk in graph.stream(payload, config, stream_mode="updates"):
        for node, update in chunk.items():
            if node == "__interrupt__":
                continue
            run.emit(
                "node",
                node=node,
                notes=(update or {}).get("notes", [])[-3:],
                summary=_summarise(
                    {
                        k: v
                        for k, v in (update or {}).items()
                        if k not in ("notes", "messages")
                    }
                ),
            )
            # The node reports an id, not the row. Read the row back from
            # ops.agent_actions so the console shows what the database
            # actually holds -- the same record the approval is checked
            # against -- rather than a copy assembled in Python.
            if (update or {}).get("action_id"):
                rows = db.query(
                    "SELECT action_id, action_type, risk_level, is_reversible, "
                    "approval_status, incident_id FROM ops.agent_actions "
                    "WHERE action_id=%s",
                    (update["action_id"],),
                )
                if rows:
                    run.action = dict(rows[0])


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # the console is the UI, not the terminal
        pass

    # -- helpers --------------------------------------------------------

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj: Any, code: int = 200) -> None:
        self._send(code, json.dumps(obj, default=str).encode(), "application/json")

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    # -- routes ---------------------------------------------------------

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            return self._send(200, PAGE.read_bytes(), "text/html; charset=utf-8")
        if path == "/api/bootstrap":
            return self._json(
                {
                    "scenarios": [
                        {"id": s.id, "title": s.title, "family": s.family}
                        for s in sorted(failures.SCENARIOS.values(), key=lambda s: s.id)
                    ],
                    "approvers": db.query(
                        "SELECT username, display_name, team_name, max_risk "
                        "FROM ops.approvers WHERE is_active ORDER BY max_risk, username"
                    ),
                }
            )
        if path == "/api/events":
            return self._sse()
        return self._json({"error": "not found"}, 404)

    def do_POST(self):
        path = self.path.split("?")[0]
        if path == "/api/start":
            return self._start()
        if path == "/api/decide":
            return self._decide()
        return self._json({"error": "not found"}, 404)

    # -- handlers -------------------------------------------------------

    def _start(self):
        body = self._body()
        sid = body.get("scenario")
        if sid not in failures.SCENARIOS:
            return self._json({"error": f"unknown scenario {sid!r}"}, 400)

        run = Run(sid)
        with _LOCK:
            for old in [k for k, v in RUNS.items() if v.finished][
                : max(0, len(RUNS) - MAX_RUNS + 1)
            ]:
                RUNS.pop(old, None)
            RUNS[run.id] = run

        threading.Thread(target=_drive, args=(run, date.today()), daemon=True).start()
        return self._json({"run": run.id, "thread_id": run.thread_id})

    def _decide(self):
        body = self._body()
        run = RUNS.get(body.get("run", ""))
        if run is None:
            return self._json({"error": "unknown run"}, 404)
        if run.action is None:
            return self._json({"error": "no action is awaiting a decision"}, 409)

        username = body.get("username", "")
        approved = bool(body.get("approve"))
        action_id = run.action["action_id"]

        # The real path, identical to the CLI: existence, active, authority,
        # and then the database re-checking authority inside the event append.
        rc = approve_cli.decide(action_id, username, approved, body.get("note"))
        if rc != 0:
            row = db.query(
                "SELECT max_risk FROM ops.approvers WHERE username=%s", (username,)
            )
            return self._json(
                {
                    "ok": False,
                    "refused": True,
                    "reason": (
                        f"{username} has max_risk="
                        f"'{row[0]['max_risk'] if row else 'unknown'}' but this action is "
                        f"risk_level='{run.action['risk_level']}'"
                        if rc == 2
                        else "the action is no longer pending"
                    ),
                },
                200,
            )

        run.decision = {"approved": approved, "username": username}
        run.decided.set()
        return self._json({"ok": True, "approved": approved})

    def _sse(self):
        run_id = ""
        if "?" in self.path:
            for part in self.path.split("?", 1)[1].split("&"):
                k, _, v = part.partition("=")
                if k == "run":
                    run_id = v
        run = RUNS.get(run_id)
        if run is None:
            return self._json({"error": "unknown run"}, 404)

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        while True:
            try:
                ev = run.events.get(timeout=20)
            except queue.Empty:
                # A comment frame keeps the connection from being reaped by a
                # proxy while the run waits on a human.
                try:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    continue
                except (BrokenPipeError, ConnectionResetError):
                    return
            try:
                self.wfile.write(f"data: {json.dumps(ev, default=str)}\n\n".encode())
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                return  # browser closed the tab
            if ev.get("kind") == "eof":
                return


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=8900)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--scenario", default=None, help="preselect a scenario in the UI")
    args = ap.parse_args()

    if not PAGE.exists():
        raise SystemExit(f"missing {PAGE}")

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"operator console on http://{args.host}:{args.port}")
    print("approvals go through ops.approvers and the hash-chained event log;")
    print("pick an approver below the action's risk level to see it refused.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
