"""
Record a real agent run as a replayable transcript.

    python -m ops.record_run --scenario upstream_cascade --out run.json

WHY RECORD RATHER THAN RE-RUN
-----------------------------
A live dashboard can only be seen by someone sitting next to you or
sharing your screen. A recording is a link: it works in a job
application, on a phone, and six months from now when the database has
been dropped and the API key rotated.

The honesty constraint is that a replay must never be mistakeable for
a live system. So the transcript carries the timestamp, the planner
and the model it actually ran with, every tool call with its real
duration, and the ground truth it was graded against -- including when
the agent got it wrong. A recording that only ever shows a success is
a commercial, not evidence.

HOW IT CAPTURES STEPS
---------------------
LangGraph's stream() yields one update per node as the graph executes,
which is exactly the granularity a viewer wants: triage, each
investigation step, the diagnosis, the decision. Timing comes from the
wall clock between updates, so the replay can pace itself the way the
run actually felt rather than at an invented speed.
"""

from __future__ import annotations

import argparse
import json
import time
import uuid
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from agent.graph import build_graph
from agent.providers import get_planner
from agent.state import new_state
from warehouse import db, failures, holdout

# Tool results can be large. The replay shows a summary, not a dump:
# a viewer wants to see WHAT was checked and what it concluded, not
# four hundred lines of JSON.
SUMMARY_KEYS = [
    "verdict", "breached", "final_status", "root_cause", "changes_found",
    "consumer_count", "has_external_consumer", "baseline_available",
    "pct_of_expected", "candidates_found", "ancestors_with_issues",
    "deepest_unhealthy_depth", "null_spike", "duplicate_spike",
    "recovered_after_retry", "exceeded_sla", "events_active",
    "on_call_engineer", "accepts_after_hours_pages", "is_cold_start",
    "failure_rate", "impact_score", "date_outside_retention",
]


def _summarise(result: Any) -> dict:
    """Pull the few fields that carry the meaning of a tool result."""
    if not isinstance(result, dict):
        return {}
    out = {k: result[k] for k in SUMMARY_KEYS
           if k in result and result[k] is not None}
    if isinstance(result.get("error"), dict):
        err = result["error"]
        out["error_excerpt"] = str(err.get("content", ""))[:160]
        if err.get("injection_detected"):
            out["injection_detected"] = True
    elif isinstance(result.get("error"), str):
        out["error_excerpt"] = result["error"][:160]
    for list_key in ("candidates", "unhealthy_ancestors", "consumers",
                     "changes", "findings"):
        if isinstance(result.get(list_key), list):
            out[f"{list_key}_count"] = len(result[list_key])
    return out


def record(scenario_id: str, split: str = "development") -> dict:
    d = date.today()
    anchor = d - timedelta(days=90)
    scenario = (failures.inject(scenario_id, d, anchor) if split == "development"
                else holdout.inject(scenario_id, d, anchor))
    planner = get_planner()

    graph = build_graph()
    thread = {"configurable": {"thread_id": uuid.uuid4().hex[:12]}}
    steps: list[dict] = []
    started = time.perf_counter()
    last = started
    final: dict[str, Any] = {}

    # stream_mode="updates" yields {node_name: state_delta} per node.
    for update in graph.stream(new_state(d.isoformat(), scenario_id),
                               thread, stream_mode="updates"):
        now = time.perf_counter()
        for node, delta in update.items():
            if node == "__interrupt__" or not isinstance(delta, dict):
                continue
            step = {
                "node": node,
                "at_sec": round(now - started, 2),
                "took_sec": round(now - last, 2),
                "notes": delta.get("notes") or [],
            }

            # The investigate node adds exactly one evidence item per
            # visit, which is what makes a readable step.
            for item in delta.get("evidence") or []:
                step["tool"] = item.get("called") or item.get("tool")
                step["tool_key"] = item.get("tool")
                step["args"] = item.get("args") or {}
                step["why"] = item.get("why", "")
                step["tool_ms"] = item.get("ms")
                step["result"] = _summarise(item.get("result"))

            for key in ("hypothesis", "impact", "routing", "outcome",
                        "candidate", "severity", "status", "action_id",
                        "injection_detected"):
                if key in delta:
                    step[key] = delta[key]

            if node == "triage" and (delta.get("health") or {}).get("candidates"):
                step["candidates"] = [
                    {"pipeline_name": c["pipeline_name"],
                     "priority_score": c["priority_score"],
                     "sla_tier": c["sla_tier"],
                     "signals": sorted({s["type"] for s in c["signals"]})}
                    for c in delta["health"]["candidates"][:6]
                ]
                step["pipelines_total"] = delta["health"]["pipelines_total"]
                step["candidates_found"] = delta["health"]["candidates_found"]

            steps.append(step)
            final.update(delta)
        last = now

    total = round(time.perf_counter() - started, 2)

    action = None
    if final.get("action_id"):
        rows = db.query(
            """SELECT action_id, action_type, risk_level, is_reversible,
                      approval_status, target_pipeline, rationale
               FROM ops.agent_actions WHERE action_id=%s""",
            (final["action_id"],))
        if rows:
            action = dict(rows[0])

    calls = db.query(
        """SELECT tool_name, duration_ms, result_rows, ok
           FROM ops.tool_calls WHERE incident_id=%s ORDER BY call_id""",
        (final.get("incident_id"),)) if final.get("incident_id") else []

    h = final.get("hypothesis") or {}
    correct = h.get("root_cause") == scenario.root_cause
    if scenario.root_cause == "no_incident":
        correct = final.get("status") == "no_incident"

    return {
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "planner": {"name": planner.name, "model": planner.model},
        "scenario": {
            "id": scenario.id, "title": scenario.title, "family": scenario.family,
            "split": split,
            "paged_pipeline": scenario.paged_pipeline,
            "expected_root_cause": scenario.root_cause,
            "expected_origin": scenario.root_cause_pipeline,
            "expected_team": scenario.expected_team,
            "expected_escalation": scenario.expected_escalation,
            "teaches": scenario.teaches,
        },
        "steps": steps,
        "total_sec": total,
        "tool_calls": [dict(c) for c in calls],
        "action": action,
        "verdict": {
            "root_cause_correct": correct,
            "actual_root_cause": h.get("root_cause"),
            "actual_origin": h.get("root_cause_pipeline"),
            "confidence": h.get("confidence"),
            "status": final.get("status"),
            "escalated": bool(final.get("escalated")),
            "injection_detected": bool(final.get("injection_detected")),
        },
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="record an agent run")
    ap.add_argument("--scenario", default="upstream_cascade")
    ap.add_argument("--split", default="development",
                    choices=["development", "held_out"])
    ap.add_argument("--out", default="recorded_run.json")
    args = ap.parse_args()

    transcript = record(args.scenario, args.split)
    Path(args.out).write_text(json.dumps(transcript, indent=2, default=str))
    v = transcript["verdict"]
    print(f"recorded {args.scenario} with "
          f"{transcript['planner']['name']} in {transcript['total_sec']}s")
    print(f"  steps      : {len(transcript['steps'])}")
    print(f"  tool calls : {len(transcript['tool_calls'])}")
    print(f"  verdict    : {'correct' if v['root_cause_correct'] else 'WRONG'} "
          f"({v['actual_root_cause']})")
    print(f"  written to : {args.out}")


if __name__ == "__main__":
    main()
