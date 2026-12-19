"""
End-to-end walkthrough: triage -> diagnose -> impact -> route -> propose.

Runs the tools directly (no LLM yet) so the plumbing can be demonstrated
and reviewed before an agent is wired in. Step 4 replaces the hardcoded
sequence below with a LangGraph agent that chooses the tools itself.

    python -m ops.demo upstream_cascade
"""

from __future__ import annotations

import sys
from datetime import date, timedelta

from mcp_server import tools as T
from warehouse import failures


def run(scenario: str = "upstream_cascade") -> int:
    d = date.today()
    s = failures.inject(scenario, d, d - timedelta(days=90))
    print(f"scenario   {s.id}  [{s.family}]")
    print(f"ground truth: {s.root_cause}"
          f"{' in ' + s.root_cause_pipeline if s.root_cause_pipeline else ''}"
          f"  owner={s.expected_team}\n")

    # ---- 1. triage --------------------------------------------------
    h = T.get_platform_health(d.isoformat())
    print(f"TRIAGE     {h['candidates_found']} candidates "
          f"from {h['pipelines_total']} pipelines")
    for c in h["candidates"][:6]:
        kinds = ",".join(sorted({x["type"] for x in c["signals"]}))
        print(f"  {c['priority_score']:>8.1f}  {c['pipeline_name']:<42}"
              f"{c['sla_tier']}  {kinds}")
    if not h["candidates"]:
        print("\n  nothing to investigate -- correct outcome for a control day")
        return 0

    top = h["candidates"][0]

    # A candidate is not automatically an incident. This demo applies two
    # crude checks that the Step 4 agent will do properly with judgement:
    # a trivially low priority score, and a signal the platform itself
    # already explains (a manual backfill, a recovered retry).
    benign = [s.get("likely_benign") for s in top["signals"]
              if s.get("likely_benign")]
    if top["priority_score"] < 10 or benign:
        print(f"\nASSESS     top candidate scores {top['priority_score']} "
              f"({top['pipeline_name']})")
        for b in benign:
            print(f"           benign: {b}")
        print("           -> no incident. Closing with no action is the "
              "correct outcome here.")
        inc = T.open_incident(d.isoformat(), None, "none")["incident_id"]
        T.close_incident_no_action(
            inc, "only benign or low-impact anomalies present")
        print(f"           closed {inc} with root_cause=no_incident")
        return 0
    inc = T.open_incident(d.isoformat(), top["pipeline_name"], "sev1")["incident_id"]

    # ---- 2. find the origin -----------------------------------------
    up = T.trace_upstream(top["pipeline_name"], d.isoformat())
    if up["unhealthy_ancestors"]:
        origin = next(a for a in up["unhealthy_ancestors"]
                      if a["depth"] == up["deepest_unhealthy_depth"])
        origin_name, origin_team = origin["pipeline_name"], origin["owner_team"]
        print(f"\nDIAGNOSE   top candidate is a victim; origin is "
              f"{origin_name} at depth {origin['depth']}")
    else:
        # Triage already surfaced the root cause: nothing upstream of it
        # is unhealthy, so this IS the origin.
        origin_name, origin_team = top["pipeline_name"], top["owner_team"]
        print(f"\nDIAGNOSE   no unhealthy ancestors; {origin_name} is the origin")

    # ---- 3. blast radius --------------------------------------------
    imp = T.get_affected_consumers(origin_name)
    print(f"\nIMPACT     {imp['consumer_count']} consumers, "
          f"external={imp['has_external_consumer']}, "
          f"score={imp['impact_score']}")
    for c in imp["consumers"][:3]:
        print(f"           - {c['name']} ({c['kind']}, {c['criticality']}, "
              f"external={c['is_external']})")

    # ---- 4. routing --------------------------------------------------
    oc = T.get_on_call(origin_team)
    print(f"\nROUTE      {oc.get('on_call_engineer')} / "
          f"{oc.get('slack_channel')} / "
          f"after_hours={oc.get('accepts_after_hours_pages')}")
    if oc.get("note"):
        print(f"           ! {oc['note'][:90]}")

    # ---- 5. record + propose ----------------------------------------
    T.record_diagnosis(inc, s.root_cause, origin_name, 0.9,
                       "walked the DAG to the deepest unhealthy ancestor",
                       assigned_team=origin_team, severity="sev1")
    a = T.propose_action(inc, "backfill", {"partition": d.isoformat()},
                         origin_name, "high", False,
                         "backfill once the source lands")
    print(f"\nPROPOSE    action #{a['action_id']} risk=high -> "
          f"{a['approval_status']}  (nothing has changed)")
    print(f"           approve with: python -m ops.approve "
          f"--approve {a['action_id']}   # token from APPROVER_TOKEN")
    return a["action_id"]


if __name__ == "__main__":
    run(sys.argv[1] if len(sys.argv) > 1 else "upstream_cascade")
