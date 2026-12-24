"""
Run queued jobs: investigate, and execute what a human approved.

    python -m api.worker            # until stopped
    python -m api.worker --once     # drain the queue, then exit

The worker holds the investigator and executor logins and no approver
login, so it can propose and execute but never approve. Several may run
at once; the database hands each job to one of them.

If a worker dies, its lease lapses and the job is queued once more. The
graph then continues from its last Postgres checkpoint. An execution
cannot happen twice: ops.claim_execution refuses the second claim, and
an execution that died midway is escalated, not repeated.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import os
import signal
import socket
import threading
import uuid
from datetime import timedelta

from langgraph.types import Command

from agent.graph import build_graph, postgres_checkpointer
from agent.state import new_state
from mcp_server import tools as T
from mcp_server.security import ApprovalRequired
from ops.approve import sweep
from warehouse import db, failures, settings

log = logging.getLogger("worker")

POLL_SEC = 1.0
HEARTBEAT_SEC = 20.0
SWEEP_SEC = 60.0


class Worker:
    def __init__(self) -> None:
        self.id = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
        self.stopping = threading.Event()

    def _call(self, sql: str, params: tuple) -> list[dict]:
        with db.as_role("investigator"):
            return db.query(sql, params)

    def _progress(self, job: dict, kind: str, data: dict, incident: str | None = None,
                  action: int | None = None) -> None:
        self._call("SELECT app.job_progress(%s,%s,%s,%s,%s,%s)",
                   (job["job_id"], self.id, kind, json.dumps(data, default=str),
                    incident, action))

    # -- one job --------------------------------------------------------

    def run_one(self) -> bool:
        """Claim and run one job. False when there was nothing to do."""
        rows = self._call("SELECT * FROM app.claim_job(%s)", (self.id,))
        if not rows:
            return False
        job = rows[0]
        log.info("job %s: %s, attempt %s", job["job_id"], job["kind"], job["attempts"])

        done = threading.Event()
        beat = threading.Thread(target=self._heartbeat, args=(job, done), daemon=True)
        beat.start()
        try:
            run = self._investigate if job["kind"] == "investigate" else self._execute
            ok, result, error = run(job)
        except Exception as exc:
            log.exception("job %s failed", job["job_id"])
            # The detail is for the log. A client gets the kind of error.
            ok, result, error = False, {}, f"{type(exc).__name__} (see the worker log)"
        finally:
            done.set()
            beat.join()
        self._call("SELECT app.finish_job(%s,%s,%s,%s,%s)",
                   (job["job_id"], self.id, ok, json.dumps(result, default=str), error))
        return True

    def _heartbeat(self, job: dict, done: threading.Event) -> None:
        while not done.wait(HEARTBEAT_SEC):
            try:
                held = self._call("SELECT app.heartbeat_job(%s,%s) AS ok",
                                  (job["job_id"], self.id))[0]["ok"]
            except Exception:
                log.warning("job %s: heartbeat failed, will retry", job["job_id"])
                continue
            if not held:
                log.error("job %s: lost the lease; its result will be refused", job["job_id"])
                return

    def _investigate(self, job: dict) -> tuple[bool, dict, str | None]:
        with _graph() as graph:
            cfg = {"configurable": {"thread_id": job["thread_id"]}}
            snapshot = graph.get_state(cfg)
            if not snapshot.values:
                if job["scenario"]:
                    self._inject(job)
                self._stream(job, graph, new_state(job["logical_date"].isoformat(),
                                                   job["scenario"]), cfg)
            elif snapshot.next and "await_approval" not in snapshot.next:
                self._stream(job, graph, None, cfg)      # continue a crashed run
            state = graph.get_state(cfg).values
        return True, {"status": state.get("status"), "incident_id": state.get("incident_id"),
                      "action_id": state.get("action_id")}, None

    def _inject(self, job: dict) -> None:
        # The API refuses these too. Checked again because this is the
        # line that clears the incident history.
        if settings.is_production():
            raise RuntimeError("scenarios are disabled in production")
        d = job["logical_date"]
        s = failures.inject(job["scenario"], d, d - timedelta(days=90))
        self._progress(job, "scenario", {"id": s.id, "title": s.title})

    def _execute(self, job: dict) -> tuple[bool, dict, str | None]:
        waiting: tuple = ()
        if job["thread_id"]:
            with _graph() as graph:
                cfg = {"configurable": {"thread_id": job["thread_id"]}}
                waiting = graph.get_state(cfg).next
                if "await_approval" in waiting:
                    self._stream(job, graph, Command(resume="approved-by-human"), cfg)
                elif "execute" in waiting:
                    self._stream(job, graph, None, cfg)
        if not {"await_approval", "execute"} & set(waiting):
            # No paused run to wake: it was proposed over MCP, or the run
            # already ended. Same tool, same database checks.
            with db.as_role("executor"), contextlib.suppress(ApprovalRequired):
                T.execute_approved_action(job["action_id"])
        # What happened is what the database says happened.
        with db.as_role("executor"):
            row = db.query("SELECT a.approval_status, i.status AS incident_status "
                           "FROM ops.agent_actions a JOIN ops.incidents i USING (incident_id) "
                           "WHERE action_id=%s", (job["action_id"],))
        if not row:
            return False, {}, "the action no longer exists"
        ok = row[0]["approval_status"] == "executed"
        return ok, row[0], None if ok else f"the action is {row[0]['approval_status']}"

    def _stream(self, job: dict, graph, payload, cfg: dict) -> None:
        """Record one event per completed graph node."""
        for chunk in graph.stream(payload, cfg, stream_mode="updates"):
            for node, update in chunk.items():
                if node == "__interrupt__":
                    continue
                u = update or {}
                data = {"node": node, "notes": [str(n)[:500] for n in u.get("notes", [])]}
                if u.get("evidence"):
                    data["tools"] = [e["called"] for e in u["evidence"]]
                self._progress(job, "node", data, u.get("incident_id"), u.get("action_id"))

    # -- loop -----------------------------------------------------------

    def run_forever(self) -> None:
        threading.Thread(target=self._sweep_loop, daemon=True).start()
        while not self.stopping.is_set():
            try:
                busy = self.run_one()
            except Exception:
                # Usually the database restarting. A worker that exits on
                # that needs a person to notice.
                log.exception("could not reach the queue; retrying")
                busy = False
            if not busy:
                self.stopping.wait(POLL_SEC)

    def _sweep_loop(self) -> None:
        """Expire stale proposals and escalate crashed executions."""
        while not self.stopping.wait(SWEEP_SEC):
            try:
                expired, recovered = sweep()
                if expired or recovered:
                    log.info("sweep: expired %s, recovered %s", expired, recovered)
            except Exception:
                log.exception("sweep failed")


@contextlib.contextmanager
def _graph():
    saver, cm = postgres_checkpointer()
    try:
        yield build_graph(saver)
    finally:
        cm.__exit__(None, None, None)


def main() -> None:
    ap = argparse.ArgumentParser(description="run queued jobs")
    ap.add_argument("--once", action="store_true", help="drain the queue, then exit")
    args = ap.parse_args()
    settings.enforce("worker", roles=("investigator", "executor"), forbidden=("approver", "api"),
                     base=False)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    worker = Worker()
    if args.once:
        while worker.run_one():
            pass
        return
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: worker.stopping.set())
    log.info("worker %s ready", worker.id)
    worker.run_forever()
    log.info("stopped")


if __name__ == "__main__":
    main()
