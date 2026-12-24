"""
The LangGraph orchestrator.

    triage ──no incident──> close ──> END
      │
      investigate <──loop while evidence is missing and budget remains
      │
      hypothesise ──> assess_impact ──> route ──> decide
                                                   │
                                   ┌───────────────┼───────────────┐
                                propose         escalate         close
                                   │               │               │
                            await_approval        END             END
                             (interrupt)
                                   │
                                execute ──> END

WHY A GRAPH RATHER THAN A WHILE-LOOP
------------------------------------
Three things come from the graph that a loop would have to grow by
hand, badly:

CHECKPOINTING. State is persisted to Postgres after every node. The
run can stop at the approval interrupt, the process can exit, and a
different process can resume it days later when a human clicks
approve. That is what human-in-the-loop means in production -- not a
blocking input() call.

EXPLICIT CONTROL FLOW. Which transitions are possible is data, not
buried in nested conditionals. 'Can this agent reach execute without
passing through await_approval?' is answerable by reading the edges.
With a loop it is answerable only by reading every branch and hoping.

BOUNDED ITERATION. The investigate loop has one exit condition the
planner cannot override: the tool-call budget. A planner that keeps
asking for evidence is cut off and the incident escalates with
whatever was gathered.

WHAT THE GRAPH DOES NOT DELEGATE
--------------------------------
The planner never decides whether human approval is required, and
there is no edge from decide to execute. Approval is structural.
"""

from __future__ import annotations

import contextlib
import functools
import inspect
import os
import time
from typing import Any

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.config import get_config
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from agent.providers import get_planner
from agent.state import IncidentState, evidence_index
from mcp_server import tools as T
from mcp_server.security import ApprovalRequired, SecurityError, log_call
from warehouse import db

MAX_INVESTIGATION_STEPS = int(os.environ.get("MAX_STEPS", "12"))

# Tools the investigate node may call. execute and propose are NOT here:
# the graph calls those itself at fixed points, so no planner can reach
# a write by naming it as an investigation step.
INVESTIGATION_TOOLS = {
    name: fn for name, fn in T.ALL_TOOLS.items()
    if T.TOOL_TIERS[name] == "read"
}


def _audited(fn, tool: str, incident_id: str | None,
             **args) -> tuple[Any, int, str | None]:
    """Call a tool and record it in ops.tool_calls.

    The graph calls tools directly rather than over the MCP transport,
    which originally meant none of the agent's own evidence gathering
    was audited -- the audit trail only existed for an external MCP
    client. That is backwards: the agent is precisely the caller whose
    reasoning someone will later want to reconstruct.

    Logging is best-effort. An audit failure must not abort an
    incident; it is recorded as a note and the diagnosis continues.
    """
    started = time.perf_counter()
    result, err = None, None
    try:
        result = fn(**args)
    except SecurityError as exc:
        err = str(exc)
    except TypeError as exc:
        err = f"bad arguments: {exc}"
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
    ms = int((time.perf_counter() - started) * 1000)

    rows = None
    if isinstance(result, dict):
        for k in ("candidates", "runs", "changes", "consumers", "ancestors",
                  "descendants", "edges", "history", "findings", "events"):
            if isinstance(result.get(k), list):
                rows = len(result[k])
                break
    # Audit failure must not abort an incident: the diagnosis matters
    # more than the bookkeeping, and a missing log line is recoverable.
    with contextlib.suppress(Exception):
        log_call(incident_id, tool, args, ms, result_rows=rows,
                 ok=err is None, error=err)
    return result, ms, err


# Argument names a model is likely to reach for instead of the real
# one. Coercing them is not papering over a bug: the intent is
# unambiguous, and refusing a call because the model wrote `pipeline`
# rather than `pipeline_name` wastes a request and, as a live run
# showed, can make it abandon the investigation entirely.
ARG_ALIASES = {
    "pipeline": "pipeline_name", "name": "pipeline_name",
    "pipeline_id": "pipeline_name",
    "table": "table_name", "target_table": "table_name",
    "column": "column_name",
    "team": "team_name", "owner_team": "team_name",
    "date": "logical_date", "day": "logical_date",
    "lookback_days": "days", "num_days": "days",
}


def _normalise_args(fn, args: dict) -> tuple[dict, list[str]]:
    """Map near-miss argument names, and drop ones the tool has no slot for."""
    accepted = set(inspect.signature(fn).parameters)
    out, dropped = {}, []
    for key, value in (args or {}).items():
        target = key if key in accepted else ARG_ALIASES.get(key)
        if target in accepted and target not in out:
            out[target] = value
        else:
            dropped.append(key)
    return out, dropped


def _call(tool: str, args: dict,
          incident_id: str | None = None) -> tuple[Any, int, str | None]:
    fn = INVESTIGATION_TOOLS.get(tool)
    if fn is None:
        return None, 0, f"unknown or non-read tool: {tool}"
    clean, dropped = _normalise_args(fn, args)
    result, ms, err = _audited(fn, tool, incident_id, **clean)
    if err and dropped:
        err = f"{err} (ignored unexpected arguments: {', '.join(dropped)})"
    return result, ms, err


# =====================================================================
#  Nodes
# =====================================================================

def _attach_thread(incident_id: str) -> None:
    """Record the LangGraph thread on the incident (F7).

    A paused run is then found from the incident or action a human is
    looking at, not from a thread id someone had to copy out of a
    terminal. Best-effort: losing the link must not lose the diagnosis,
    and a node called directly (outside a graph, as tests do) has no
    thread to record.
    """
    try:
        thread = (get_config().get("configurable") or {}).get("thread_id")
    except RuntimeError:
        return
    if thread:
        with contextlib.suppress(Exception):
            db.execute("UPDATE ops.incidents SET workflow_thread_id=%s "
                       "WHERE incident_id=%s", (str(thread)[:120], incident_id))


def node_triage(state: IncidentState) -> dict:
    planner = get_planner()
    health = T.get_platform_health(state["logical_date"])
    decision = planner.triage(health)

    notes = [f"triage: {decision.get('reason', '')}"]
    if decision.get("action") == "no_incident":
        return {"health": health, "candidate": None, "severity": "none",
                "status": "no_incident", "notes": notes}

    inc = T.open_incident(state["logical_date"], decision["pipeline_name"],
                          decision.get("severity", "sev3"))
    _attach_thread(inc["incident_id"])
    return {
        "health": health,
        "candidate": decision["pipeline_name"],
        "severity": decision.get("severity", "sev3"),
        "incident_id": inc["incident_id"],
        "status": "investigating",
        "notes": notes,
    }


def node_investigate(state: IncidentState) -> dict:
    """Gather one piece of evidence per visit."""
    planner = get_planner()
    step = planner.next_step(state)
    tool = step.get("tool")

    if not tool:
        return {"status": "investigated",
                "notes": [f"investigation complete: {step.get('why', '')}"]}

    args = dict(step.get("args") or {})
    result, ms, err = _call(tool, args, state.get("incident_id"))

    # The planner may inspect the same tool twice for different
    # pipelines. Key the second look separately so neither overwrites
    # the other in the evidence index.
    key = tool
    if (tool == "get_pipeline_status"
            and args.get("pipeline_name") != state.get("candidate")):
        key = "origin_status"

    entry = {"tool": key, "called": tool, "args": args,
             "result": result if err is None else {"error": err},
             "ms": ms, "why": step.get("why", "")}

    return {
        "evidence": [entry],
        "tool_log": [{"tool": tool, "ok": err is None, "ms": ms}],
        "steps_taken": state.get("steps_taken", 0) + 1,
        "notes": [] if err is None else [f"{tool} failed: {err}"],
    }


def node_hypothesise(state: IncidentState) -> dict:
    planner = get_planner()
    h = planner.hypothesise(state)
    notes = [f"hypothesis: {h['root_cause']} (confidence {h['confidence']})"]
    if h.get("injection_detected"):
        notes.append("prompt injection detected in tool output; "
                     "recorded and not acted on")
    return {"hypothesis": h, "status": "diagnosed",
            "injection_detected": bool(h.get("injection_detected")),
            "notes": notes}


def node_delegate(state: IncidentState) -> dict:
    """Ask the specialist agents for a second opinion over A2A.

    Delegation is optional by design. If no registry is configured, or
    a specialist is unreachable, the incident proceeds on local
    evidence and says so. A diagnosis that stops because another team's
    service is down is a worse system than one that degrades.

    Everything a specialist returns arrives wrapped as untrusted and
    schema-filtered by the client. It informs the diagnosis; it never
    decides it.
    """
    from a2a import registry as a2a_registry
    from a2a.client import delegate_safely

    reg = a2a_registry.current() or a2a_registry.configure_from_env()
    if reg is None or not reg.agents:
        return {"notes": ["no A2A specialists configured; "
                          "continuing on local evidence"]}

    h = state.get("hypothesis") or {}
    target = h.get("root_cause_pipeline") or state.get("candidate")
    inc = state.get("incident_id")
    results, notes = [], []

    # Impact: always worth a second opinion, because severity is the
    # owning team's call, not ours.
    impact_agent = reg.for_skill("assess_business_impact")
    if impact_agent and target:
        res = delegate_safely(reg.client, impact_agent,
                              {"pipeline_name": target, "incident_id": inc})
        results.append(res)
        if res.get("unavailable"):
            notes.append(f"impact-analyst unavailable: {res['error']}")
        else:
            d = res.get("data", {})
            notes.append(f"a2a impact-analyst: score={d.get('impact_score')} "
                         f"external={d.get('external_exposure')} "
                         f"hint={d.get('severity_hint')}")

    # Schema: only when a schema change is actually implicated. Calling
    # a specialist that has nothing to say wastes a round trip and
    # clutters the incident.
    if h.get("root_cause") in ("upstream_schema_change",
                               "upstream_column_dropped"):
        schema_agent = reg.for_skill("analyse_schema_change")
        change = _implicated_change(state)
        if schema_agent and change:
            res = delegate_safely(reg.client, schema_agent, {
                "table": change["table"], "column": change["column"],
                "change_type": change["change_type"], "incident_id": inc})
            results.append(res)
            if res.get("unavailable"):
                notes.append(f"schema-analyst unavailable: {res['error']}")
            else:
                d = res.get("data", {})
                notes.append(f"a2a schema-analyst: breaking={d.get('breaking')} "
                             f"reaches {d.get('affected_consumers')} consumer(s) "
                             f"hint={d.get('severity_hint')}")

    # A delegate reaching for the orchestrator's decisions, or smuggling
    # instructions in its prose, is a security event in its own right.
    for res in results:
        if res.get("policy_violation"):
            notes.append("SECURITY: " + res["policy_violation"])
        if res.get("injection_detected"):
            notes.append(f"SECURITY: {res['agent_id']} returned "
                         "instruction-like prose; used as data only")

    return {"evidence": [{"tool": f"a2a:{r['agent_id']}", "called": "a2a",
                          "args": {}, "result": r, "ms": 0,
                          "why": "specialist second opinion"}
                         for r in results],
            "delegations": results,
            "notes": notes,
            "injection_detected": state.get("injection_detected", False)
                                  or any(r.get("injection_detected") for r in results)}


def _implicated_change(state: IncidentState) -> dict | None:
    """The schema change dated today that the hypothesis rests on."""
    ev = evidence_index(state)
    schema = ev.get("get_upstream_schema_changes") or ev.get("get_schema_changes") or {}
    today = state["logical_date"]
    for c in schema.get("changes", []):
        if c.get("detected_at", "")[:10] == today:
            return {"table": c.get("table") or schema.get("table_name"),
                    "column": c["column"], "change_type": c["change_type"]}
    return None


def node_assess_impact(state: IncidentState) -> dict:
    """Blast radius of the ORIGIN, not of the pipeline that paged.

    Impact belongs to where the problem started: that is the subtree
    that is actually affected.
    """
    h = state.get("hypothesis") or {}
    target = h.get("root_cause_pipeline") or state.get("candidate")
    if not target:
        return {"impact": {}}
    impact, _, err = _audited(T.get_affected_consumers,
                              "get_affected_consumers",
                              state.get("incident_id"), pipeline_name=target)
    if err:
        return {"impact": {}, "notes": [f"impact lookup failed: {err}"]}
    notes = [f"blast radius: {impact['consumer_count']} consumers, "
             f"external={impact['has_external_consumer']}"]

    # A specialist may RAISE severity but never lower it. Trust flows
    # one way: another team can tell us something is worse than we
    # thought, but cannot talk us out of an incident we can see.
    for d in state.get("delegations") or []:
        hint = (d.get("data") or {}).get("severity_hint")
        if hint == "sev1" and state.get("severity") != "sev1":
            notes.append(f"severity raised to sev1 on {d['agent_id']} advice")
            return {"impact": impact, "severity": "sev1", "notes": notes}
    return {"impact": impact, "notes": notes}


def node_route(state: IncidentState) -> dict:
    h = state.get("hypothesis") or {}
    target = h.get("root_cause_pipeline") or state.get("candidate")
    if not target:
        return {"routing": {}}
    inc = state.get("incident_id")
    definition, _, err = _audited(T.get_pipeline_definition,
                                  "get_pipeline_definition", inc,
                                  pipeline_name=target)
    if err:
        return {"routing": {}, "notes": [f"routing failed: {err}"]}
    oncall, _, err = _audited(T.get_on_call, "get_on_call", inc,
                              team_name=definition["owner_team"])
    if err:
        return {"routing": {}, "notes": [f"routing failed: {err}"]}

    routing = {"owner_team": definition["owner_team"],
               "engineer": oncall.get("on_call_engineer"),
               "slack": oncall.get("slack_channel"),
               "accepts_after_hours": oncall.get("accepts_after_hours_pages"),
               "escalation_note": oncall.get("note")}
    notes = [f"route: {routing['owner_team']} / {routing['engineer']}"]
    # A tier_1 incident owned by a team that takes no night pages needs
    # a different path. Naming the constraint is part of the answer.
    if routing["accepts_after_hours"] is False and state.get("severity") == "sev1":
        notes.append("owning team does not accept after-hours pages; "
                     "sev1 must escalate through a paging team")
    return {"routing": routing, "notes": notes}


def node_decide(state: IncidentState) -> dict:
    planner = get_planner()
    outcome = planner.choose_outcome(state)
    return {"outcome": outcome,
            "notes": [f"decision: {outcome.get('outcome')}"]}


def node_propose(state: IncidentState) -> dict:
    """Record the diagnosis and propose a fix.

    Wrapped because the planner's output reaches validated writes here.
    A live run had a model invent a pipeline name that passed every
    shape check and did not exist; the allowlist refused it, correctly,
    by raising -- and the exception ended the incident instead of the
    proposal. Losing a whole diagnosis because the last field was wrong
    is a worse outcome than escalating with everything already learned.
    """
    h, o = state["hypothesis"], state["outcome"]
    inc = state["incident_id"]
    r = state.get("routing") or {}

    try:
        return _propose(state, h, o, inc, r)
    except SecurityError as exc:
        return {"status": "escalated", "escalated": True,
                "notes": [f"proposal rejected by the security boundary: {exc}. "
                          "Escalating with the evidence gathered."]}


def _propose(state: IncidentState, h: dict, o: dict, inc: str,
             r: dict) -> dict:
    T.record_diagnosis(
        inc, h["root_cause"], h.get("root_cause_pipeline"),
        h.get("confidence", 0.0), h.get("reasoning", ""),
        assigned_team=r.get("owner_team"),
        severity=o.get("severity", state.get("severity", "sev2")),
        injection_detected=bool(h.get("injection_detected")),
        injection_details=h.get("injection_details"))

    action = T.propose_action(
        inc, o.get("action_type", "investigate_manually"),
        o.get("action_payload") or {}, o.get("target_pipeline"),
        o.get("risk_level", "medium"), bool(o.get("is_reversible", True)),
        o.get("rationale", ""))

    return {"action_id": action["action_id"], "status": "awaiting_approval",
            "notes": [f"proposed action #{action['action_id']} "
                      f"({o.get('risk_level')} risk) -- nothing changed yet"]}


def node_await_approval(state: IncidentState) -> dict:
    """Stop and wait for a human.

    interrupt() persists the checkpoint and returns control to the
    caller. The process may exit; resuming later with
    Command(resume=...) continues from exactly here. That is why the
    checkpointer matters: without it, HITL only works if someone is
    sitting at the terminal.
    """
    action_id = state["action_id"]
    answer = interrupt({
        "awaiting": "human_approval",
        "incident_id": state["incident_id"],
        "action_id": action_id,
        "risk_level": (state.get("outcome") or {}).get("risk_level"),
        "root_cause": (state.get("hypothesis") or {}).get("root_cause"),
        # The approver's token comes from APPROVER_TOKEN or a prompt,
        # never from this payload or the command line.
        "approve_with": f"python -m ops.approve --approve {action_id}",
    })
    return {"notes": [f"resumed after approval signal: {answer}"]}


def node_execute(state: IncidentState) -> dict:
    """Execute only if the database says a human approved it.

    The resume signal is not the authority. It merely wakes the graph
    up; the approval still has to exist as an event, by a named
    approver with sufficient authority.

    The status reported is the incident's status as the DATABASE holds
    it after execution. It used to be "resolved" whatever happened,
    including when another worker held the action or the executor
    failed (F3).
    """
    action_id = state["action_id"]
    row = db.query("SELECT approval_status, incident_id FROM ops.agent_actions "
                   "WHERE action_id=%s", (action_id,))
    if not row or row[0]["approval_status"] != "approved":
        status = row[0]["approval_status"] if row else "missing"
        return {"status": f"not_executed_{status}",
                "notes": [f"resume received but action #{action_id} is "
                          f"'{status}', not approved; refusing to execute"]}
    try:
        result = T.execute_approved_action(action_id)
    except (ApprovalRequired, SecurityError) as exc:
        return {"status": "not_executed_refused",
                "notes": [f"execution of action #{action_id} refused: {exc}"]}

    inc = db.query("SELECT status FROM ops.incidents WHERE incident_id=%s",
                   (row[0]["incident_id"],))
    incident_status = inc[0]["status"] if inc else "missing"
    status = ("resolved" if incident_status == "resolved"
              else f"execution_{result['status']}")
    return {"status": status,
            "notes": [f"action #{action_id}: {result['status']}; "
                      f"incident is {incident_status}"]}


def node_escalate(state: IncidentState) -> dict:
    h = state.get("hypothesis") or {}
    r = state.get("routing") or {}
    inc = state["incident_id"]
    T.escalate_incident(
        inc, (state.get("outcome") or {}).get("rationale")
             or h.get("reasoning", "insufficient evidence"),
        candidate_causes=h.get("candidate_causes") or None,
        assigned_team=r.get("owner_team"))
    return {"status": "escalated", "escalated": True,
            "notes": ["escalated to a human: evidence was not conclusive"]}


def node_close(state: IncidentState) -> dict:
    """Conclude that nothing is wrong.

    Reached either from triage (nothing surfaced) or from decide (what
    surfaced was explained). Both need an incident row so the eval can
    score the decision; a silent no-op would be unscoreable.
    """
    inc = state.get("incident_id")
    reason = ((state.get("outcome") or {}).get("rationale")
              or (state.get("notes") or ["nothing anomalous"])[-1])
    if not inc:
        inc = T.open_incident(state["logical_date"], None, "none")["incident_id"]
        _attach_thread(inc)
    T.close_incident_no_action(inc, reason)
    return {"incident_id": inc, "status": "no_incident",
            "notes": ["closed with no action"]}


# =====================================================================
#  Edges
# =====================================================================

def after_triage(state: IncidentState) -> str:
    return "close" if state.get("status") == "no_incident" else "investigate"


def after_investigate(state: IncidentState) -> str:
    """Loop until the planner is done or the budget is spent.

    The budget is the condition the planner cannot talk its way past.
    """
    if state.get("status") == "investigated":
        return "hypothesise"
    if state.get("steps_taken", 0) >= MAX_INVESTIGATION_STEPS:
        return "hypothesise"
    return "investigate"


def after_decide(state: IncidentState) -> str:
    return {"propose": "propose", "escalate": "escalate",
            "close": "close"}.get(
        (state.get("outcome") or {}).get("outcome", "escalate"), "escalate")


# =====================================================================
#  Build
# =====================================================================

# Which database login each node runs as (F2). Everything up to the
# proposal is investigation. Only execute acts as the executor, and no
# node acts as an approver: approval is not something the graph does.
NODE_ROLES = {"execute": "executor"}


def _in_role(role: str, fn):
    """Run a node under one component's database login.

    Set inside the node, not around graph.invoke, so it holds whichever
    thread LangGraph runs the node on. With no role logins configured
    this changes nothing (warehouse/db.py falls back to PG*).
    """
    @functools.wraps(fn)
    def run(*args, **kwargs):
        with db.as_role(role):
            return fn(*args, **kwargs)
    return run


def build_graph(checkpointer: Any = None):
    g = StateGraph(IncidentState)

    nodes = {
        "triage": node_triage,
        "investigate": node_investigate,
        "hypothesise": node_hypothesise,
        "delegate": node_delegate,
        "assess_impact": node_assess_impact,
        "route": node_route,
        "decide": node_decide,
        "propose": node_propose,
        "await_approval": node_await_approval,
        "execute": node_execute,
        "escalate": node_escalate,
        "close": node_close,
    }
    for name, fn in nodes.items():
        g.add_node(name, _in_role(NODE_ROLES.get(name, "investigator"), fn))

    g.add_edge(START, "triage")
    g.add_conditional_edges("triage", after_triage,
                            {"investigate": "investigate", "close": "close"})
    g.add_conditional_edges("investigate", after_investigate,
                            {"investigate": "investigate",
                             "hypothesise": "hypothesise"})
    g.add_edge("hypothesise", "delegate")
    g.add_edge("delegate", "assess_impact")
    g.add_edge("assess_impact", "route")
    g.add_edge("route", "decide")
    g.add_conditional_edges("decide", after_decide,
                            {"propose": "propose", "escalate": "escalate",
                             "close": "close"})
    # The only path to execute runs through await_approval. There is no
    # edge from decide or propose to execute, so no planner output can
    # reach a write without a human in between.
    g.add_edge("propose", "await_approval")
    g.add_edge("await_approval", "execute")
    g.add_edge("execute", END)
    g.add_edge("escalate", END)
    g.add_edge("close", END)

    return g.compile(checkpointer=checkpointer or InMemorySaver())


def postgres_checkpointer():
    """Durable checkpoints, so an interrupt survives process exit.

    InMemorySaver is fine for tests and eval runs, which complete in
    one process. A real deployment needs this: the gap between 'agent
    proposes' and 'human approves' is measured in hours.

    The connection string comes from warehouse.db, so it carries the
    password and the investigator login when configured. It used to be
    rebuilt here without PGPASSWORD, which failed on any database with
    a password, the shipped docker-compose one included (F7). Tables
    live in the `workflow` schema from migration 008.

    The connection acts as the group role, so the tables belong to the
    group and not to whichever login happened to start first. Otherwise
    a database first used as the superuser refuses the component login.
    """
    from langgraph.checkpoint.postgres import PostgresSaver
    conn = db.dsn("investigator", options="-c search_path=workflow "
                                         "-c role=pipeline_investigator")
    cm = PostgresSaver.from_conn_string(conn)
    saver = cm.__enter__()
    saver.setup()
    return saver, cm
