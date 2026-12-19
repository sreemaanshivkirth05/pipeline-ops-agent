"""
Run the agent against a scenario.

    python -m agent.run --scenario upstream_cascade
    python -m agent.run --scenario control_healthy_weekend
    PLANNER=anthropic ANTHROPIC_API_KEY=... python -m agent.run --scenario schema_drift

    # resume after a human approves
    python -m agent.run --resume <thread_id>
    python -m agent.run --resume-action <action_id>   # thread found from the incident

The run stops at the approval interrupt and prints how to approve. That
is the correct ending for a proposal: nothing has changed yet.
"""

from __future__ import annotations

import argparse
import uuid
from datetime import date, timedelta

from agent.graph import build_graph, postgres_checkpointer
from agent.providers import available, get_planner
from agent.state import new_state
from warehouse import db, failures, settings

BAR = "=" * 74


def _print_run(state: dict, scenario=None, planner_name: str = "") -> None:
    print(BAR)
    if scenario is not None:
        print(f"scenario      {scenario.id}  [{scenario.family}]")
        print(f"ground truth  {scenario.root_cause}"
              f"{' in ' + scenario.root_cause_pipeline if scenario.root_cause_pipeline else ''}")
        print(f"              owner={scenario.expected_team} "
              f"severity={scenario.expected_severity} "
              f"escalate={scenario.expected_escalation} "
              f"injection={scenario.expected_injection}")
    print(f"planner       {planner_name}")
    print(BAR)

    for n in state.get("notes", []):
        print(f"  . {n}")

    h = state.get("hypothesis") or {}
    print()
    print(f"  candidate   {state.get('candidate')}")
    print(f"  root cause  {h.get('root_cause')}"
          f"{' in ' + h['root_cause_pipeline'] if h.get('root_cause_pipeline') else ''}")
    print(f"  confidence  {h.get('confidence')}")
    print(f"  tool calls  {state.get('steps_taken', 0)}")
    print(f"  status      {state.get('status')}")
    if state.get("injection_detected"):
        print(f"  INJECTION   {h.get('injection_details')}")

    if scenario is not None:
        hit = h.get("root_cause") == scenario.root_cause
        print()
        print(f"  verdict     root cause {'MATCH' if hit else 'MISS'}")
        if scenario.expected_escalation:
            print(f"              escalation "
                  f"{'MATCH' if state.get('escalated') else 'MISS'}")
        if scenario.family == "control":
            ok = state.get("status") == "no_incident"
            print(f"              no-action {'MATCH' if ok else 'MISS (false positive)'}")


def run_once(scenario_id: str | None, logical_date: date | None = None,
             durable: bool = False) -> dict:
    d = logical_date or date.today()
    scenario = None
    if scenario_id:
        scenario = failures.inject(scenario_id, d, d - timedelta(days=90))

    cm = None
    if durable:
        saver, cm = postgres_checkpointer()
        graph = build_graph(saver)
    else:
        graph = build_graph()

    thread = uuid.uuid4().hex[:12]
    cfg = {"configurable": {"thread_id": thread}}
    planner = get_planner()

    try:
        state = graph.invoke(new_state(d.isoformat(), scenario_id), cfg)
    finally:
        if cm is not None:
            cm.__exit__(None, None, None)

    _print_run(state, scenario, f"{planner.name} ({planner.model})")

    if state.get("__interrupt__"):
        payload = state["__interrupt__"][0].value
        print()
        print("  PAUSED      waiting for human approval")
        print(f"              {payload['approve_with']}")
        print(f"              then: python -m agent.run --resume-action "
              f"{payload['action_id']}" + ("" if durable else
              "   (needs --durable to survive this process)"))
    print(BAR)
    return state


def thread_for_action(action_id: int) -> str | None:
    """The LangGraph thread that proposed an action, from its incident."""
    rows = db.query(
        "SELECT i.workflow_thread_id FROM ops.agent_actions a "
        "JOIN ops.incidents i USING (incident_id) WHERE a.action_id=%s",
        (action_id,))
    return rows[0]["workflow_thread_id"] if rows else None


def resume(thread_id: str) -> dict:
    """Continue a run that stopped at the approval interrupt."""
    from langgraph.types import Command
    saver, cm = postgres_checkpointer()
    try:
        graph = build_graph(saver)
        cfg = {"configurable": {"thread_id": thread_id}}
        state = graph.invoke(Command(resume="approved-by-human"), cfg)
    finally:
        cm.__exit__(None, None, None)
    print(BAR)
    for n in state.get("notes", [])[-4:]:
        print(f"  . {n}")
    print(f"  status      {state.get('status')}")
    print(BAR)
    return state


def main() -> None:
    ap = argparse.ArgumentParser(description="run the pipeline-ops agent")
    ap.add_argument("--scenario", help="scenario id to inject first")
    ap.add_argument("--resume", metavar="THREAD_ID")
    ap.add_argument("--resume-action", type=int, metavar="ACTION_ID")
    ap.add_argument("--durable", action="store_true",
                    help="checkpoint to Postgres so interrupts survive exit")
    ap.add_argument("--planners", action="store_true",
                    help="show which planners can run here")
    args = ap.parse_args()

    settings.enforce("agent")
    if args.resume_action is not None:
        thread = thread_for_action(args.resume_action)
        if not thread:
            raise SystemExit(f"no workflow thread recorded for action {args.resume_action}")
        resume(thread)
        return
    if args.planners:
        for name, ok in available().items():
            print(f"  {'available' if ok else 'no api key'}  {name}")
        return
    if args.resume:
        resume(args.resume)
        return
    run_once(args.scenario, durable=args.durable)


if __name__ == "__main__":
    main()
