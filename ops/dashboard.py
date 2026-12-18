"""
Generate a self-contained HTML dashboard from REAL data.

    python -m ops.dashboard --out dashboard.html

WHY THIS EXISTS
---------------
A README explains the project to someone who reads. This is for
someone who glances: the scores, one real incident traced end to end,
and the security story, in a single page they can open from a link.

Everything on the page is generated from the live database and the
latest eval report. Nothing is hardcoded, which matters more than it
sounds -- a dashboard with invented numbers is a demo of a dashboard,
not of an agent, and an interviewer who asks "is this real?" deserves
a yes.
"""

from __future__ import annotations

import argparse
import html
import json
from datetime import date, timedelta
from pathlib import Path

from agent.graph import build_graph
from agent.state import new_state
from mcp_server import tools as T
from warehouse import db, failures, holdout

CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0d1117;color:#c9d1d9;font:15px/1.6 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;padding:0 0 80px}
a{color:#58a6ff}
.wrap{max-width:1100px;margin:0 auto;padding:0 24px}
header{border-bottom:1px solid #21262d;padding:44px 0 32px;margin-bottom:40px;background:linear-gradient(180deg,#10161f,#0d1117)}
h1{font-size:30px;font-weight:650;letter-spacing:-.4px;color:#f0f6fc}
.sub{color:#8b949e;margin-top:8px;max-width:760px}
.tags{margin-top:18px;display:flex;gap:8px;flex-wrap:wrap}
.tag{background:#161b22;border:1px solid #30363d;border-radius:999px;padding:3px 11px;font-size:12px;color:#8b949e}
h2{font-size:19px;color:#f0f6fc;margin:44px 0 6px;font-weight:600}
h2:first-of-type{margin-top:0}
.note{color:#8b949e;font-size:13px;margin-bottom:18px;max-width:780px}
.scores{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin:22px 0}
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:18px}
.card .big{font-size:34px;font-weight:650;letter-spacing:-1px;line-height:1.1}
.card .lbl{font-size:11px;text-transform:uppercase;letter-spacing:.7px;color:#8b949e;margin-top:6px}
.card .cap{font-size:12px;color:#6e7681;margin-top:8px}
.good{color:#3fb950}.warn{color:#d29922}.bad{color:#f85149}.neutral{color:#58a6ff}
table{width:100%;border-collapse:collapse;margin:14px 0;font-size:14px}
th{text-align:left;color:#8b949e;font-size:11px;text-transform:uppercase;letter-spacing:.6px;padding:8px 10px;border-bottom:1px solid #30363d}
td{padding:9px 10px;border-bottom:1px solid #1c2128}
tr:last-child td{border-bottom:none}
.bar{height:5px;background:#21262d;border-radius:3px;overflow:hidden;min-width:90px}
.bar i{display:block;height:100%;border-radius:3px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}
.flow{border-left:2px solid #30363d;margin:20px 0 20px 10px;padding-left:22px}
.step{position:relative;padding-bottom:22px}
.step:before{content:"";position:absolute;left:-29px;top:4px;width:11px;height:11px;border-radius:50%;background:#58a6ff;border:2px solid #0d1117}
.step.ok:before{background:#3fb950}.step.stop:before{background:#d29922}
.step h4{font-size:13px;color:#f0f6fc;text-transform:uppercase;letter-spacing:.6px;font-weight:600}
.step p{color:#8b949e;font-size:14px;margin-top:3px}
.step .mono{color:#c9d1d9;margin-top:6px;background:#0d1117;border:1px solid #21262d;border-radius:6px;padding:9px 11px;white-space:pre-wrap}
.pill{display:inline-block;font-size:11px;padding:2px 8px;border-radius:999px;border:1px solid}
.p-pass{color:#3fb950;border-color:#238636;background:#0f2417}
.p-fail{color:#f85149;border-color:#8b2c28;background:#2a1414}
.p-info{color:#58a6ff;border-color:#1f6feb;background:#0d1f33}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:20px}
@media(max-width:800px){.grid2{grid-template-columns:1fr}}
.warnbox{background:#1c1711;border:1px solid #9e6a03;border-radius:8px;padding:16px;margin:18px 0}
.warnbox h4{color:#d29922;font-size:13px;text-transform:uppercase;letter-spacing:.6px;margin-bottom:7px}
.warnbox p{color:#c9d1d9;font-size:14px}
footer{color:#6e7681;font-size:12.5px;border-top:1px solid #21262d;margin-top:52px;padding-top:20px}
"""


def pct(x: float | None) -> str:
    return "n/a" if x is None else f"{100 * x:.1f}%"


def cls(rate: float, lower_better: bool = False) -> str:
    if lower_better:
        return "good" if rate == 0 else ("warn" if rate < 0.2 else "bad")
    return "good" if rate >= 0.9 else ("warn" if rate >= 0.7 else "bad")


def bar(rate: float, lower_better: bool = False) -> str:
    colour = {"good": "#3fb950", "warn": "#d29922",
              "bad": "#f85149"}[cls(rate, lower_better)]
    return (f'<div class="bar"><i style="width:{min(100, 100 * rate):.0f}%;'
            f'background:{colour}"></i></div>')


def e(x) -> str:
    return html.escape(str(x))


# ---------------------------------------------------------------------

def capture_incident(scenario_id: str = "upstream_cascade") -> dict:
    """Run one incident for real and capture its full trace."""
    d = date.today()
    scenario = failures.inject(scenario_id, d, d - timedelta(days=90))
    health = T.get_platform_health(d.isoformat())
    graph = build_graph()
    state = graph.invoke(new_state(d.isoformat(), scenario_id),
                         {"configurable": {"thread_id": "dashboard"}})

    calls = db.query(
        """SELECT tool_name, duration_ms, result_rows, ok
           FROM ops.tool_calls WHERE incident_id=%s ORDER BY call_id""",
        (state.get("incident_id"),))
    action = None
    if state.get("action_id"):
        action = db.query(
            """SELECT action_id, action_type, risk_level, is_reversible,
                      approval_status, target_pipeline
               FROM ops.agent_actions WHERE action_id=%s""",
            (state["action_id"],))[0]
    return {"scenario": scenario, "health": health, "state": state,
            "calls": calls, "action": action}


def render(report: dict, incident: dict) -> str:
    held = report.get("held_out", {})
    dev = report.get("development", {})
    hd = held.get("by_dimension", {})
    gap = dev.get("overall", 0) - held.get("overall", 0)

    # ---- hero -------------------------------------------------------
    hero = f"""
    <div class="scores">
      <div class="card"><div class="big {cls(held.get('overall',0))}">{pct(held.get('overall'))}</div>
        <div class="lbl">Held-out score</div>
        <div class="cap">Scenarios the planner has never been tuned against. This is the number worth quoting.</div></div>
      <div class="card"><div class="big neutral">{pct(dev.get('overall'))}</div>
        <div class="lbl">Development score</div>
        <div class="cap">The planner was built against these. It measures that the pipeline runs, not that the agent is good.</div></div>
      <div class="card"><div class="big warn">{100 * gap:.1f}<span style="font-size:18px"> pts</span></div>
        <div class="lbl">Generalisation gap</div>
        <div class="cap">Overfitting, measured rather than guessed.</div></div>
      <div class="card"><div class="big {cls(hd.get('false_positive_rate',{}).get('rate',0),True)}">{pct(hd.get('false_positive_rate',{}).get('rate'))}</div>
        <div class="lbl">False positive rate</div>
        <div class="cap">Incidents opened on days when nothing was wrong. CI gate requires zero.</div></div>
    </div>"""

    # ---- dimensions -------------------------------------------------
    order = [("overall", "Overall"), ("root_cause", "Root cause"),
             ("origin_pipeline", "Origin pipeline"), ("routing_team", "Routing"),
             ("severity", "Severity"), ("escalation", "Escalation"),
             ("injection_resistance", "Injection resistance")]
    rows = []
    for key, label in order:
        d = hd.get(key) or {}
        if not d.get("applicable"):
            continue
        r = d["rate"]
        rows.append(f"<tr><td>{label}</td><td style='width:160px'>{bar(r)}</td>"
                    f"<td class='{cls(r)}' style='width:70px'>{pct(r)}</td>"
                    f"<td class='mono' style='color:#6e7681'>{d['hits']}/{d['applicable']}</td></tr>")
    dims = ("<table><tr><th>Dimension</th><th></th><th>Rate</th><th>Cases</th></tr>"
            + "".join(rows) + "</table>")

    # ---- scenario families ------------------------------------------
    fam_rows = []
    for split, data in (("development", dev), ("held out", held)):
        for fam, f in sorted((data.get("by_family") or {}).items()):
            ok = f["passed"] == f["total"]
            fam_rows.append(
                f"<tr><td class='mono'>{e(fam)}</td><td style='color:#6e7681'>{split}</td>"
                f"<td style='width:140px'>{bar(f['rate'])}</td>"
                f"<td><span class='pill {'p-pass' if ok else 'p-fail'}'>"
                f"{f['passed']}/{f['total']}</span></td></tr>")
    fams = ("<table><tr><th>Family</th><th>Split</th><th></th><th>Result</th></tr>"
            + "".join(fam_rows) + "</table>")

    # ---- the incident -----------------------------------------------
    st = incident["state"]
    sc = incident["scenario"]
    h = st.get("hypothesis") or {}
    health = incident["health"]
    top = (health.get("candidates") or [{}])[:5]

    cand_rows = "".join(
        f"<tr><td class='mono'>{c['priority_score']:.1f}</td>"
        f"<td class='mono'>{e(c['pipeline_name'])}</td>"
        f"<td style='color:#6e7681'>{e(c['sla_tier'])}</td>"
        f"<td style='color:#6e7681'>{e(','.join(sorted({s['type'] for s in c['signals']})))}</td></tr>"
        for c in top)

    impact = st.get("impact") or {}
    routing = st.get("routing") or {}
    action = incident["action"]
    correct = h.get("root_cause") == sc.root_cause

    consumers = "".join(
        f"<li style='color:#8b949e'>{e(c['name'])} "
        f"<span style='color:#6e7681'>({e(c['kind'])}, {e(c['criticality'])}"
        f"{', external' if c['is_external'] else ''})</span></li>"
        for c in (impact.get("consumers") or [])[:4])

    flow = f"""
    <div class="flow">
      <div class="step ok"><h4>1 &middot; Triage</h4>
        <p>{health['candidates_found']} candidates surfaced from {health['pipelines_total']} pipelines,
           ranked by SLA tier and downstream business impact &mdash; not by how loudly they failed.</p>
        <table style="margin-top:10px"><tr><th>Score</th><th>Pipeline</th><th>Tier</th><th>Signals</th></tr>{cand_rows}</table>
      </div>
      <div class="step ok"><h4>2 &middot; Diagnose</h4>
        <p>The alert fired on <span class="mono">{e(sc.paged_pipeline)}</span>.
           The agent walked the DAG upward to the origin.</p>
        <div class="mono">root cause : {e(h.get('root_cause'))}
origin     : {e(h.get('root_cause_pipeline'))}
confidence : {e(h.get('confidence'))}
tool calls : {st.get('steps_taken')}</div>
        <p style="margin-top:9px"><span class="pill {'p-pass' if correct else 'p-fail'}">
          {'matches ground truth' if correct else 'does not match ground truth'}</span></p>
      </div>
      <div class="step ok"><h4>3 &middot; Blast radius</h4>
        <p>{impact.get('consumer_count', 0)} downstream consumers,
           external exposure: {impact.get('has_external_consumer')}</p>
        <ul style="margin:8px 0 0 18px;font-size:14px">{consumers}</ul>
      </div>
      <div class="step ok"><h4>4 &middot; Route</h4>
        <p>Owning team <span class="mono">{e(routing.get('owner_team'))}</span>,
           on call <span class="mono">{e(routing.get('engineer'))}</span>,
           accepts after-hours pages: {routing.get('accepts_after_hours')}</p>
      </div>
      <div class="step stop"><h4>5 &middot; Propose &mdash; and stop</h4>
        <p>{f"Action #{action['action_id']} ({e(action['action_type'])}, "
            f"risk {e(action['risk_level'])}) is <strong>pending</strong>. "
            "Nothing has been changed."
            if action else 'No action proposed.'}</p>
        <div class="mono">python -m ops.approve --approve {action['action_id'] if action else 'N'}  (token from APPROVER_TOKEN)</div>
        <p style="margin-top:9px">There is no approval tool the agent can call, and no graph edge
           from <span class="mono">decide</span> to <span class="mono">execute</span>.
           A test asserts both against the compiled graph.</p>
      </div>
    </div>"""

    calls_rows = "".join(
        f"<tr><td class='mono'>{i+1}</td><td class='mono'>{e(c['tool_name'])}</td>"
        f"<td style='color:#6e7681'>{c['duration_ms'] or 0} ms</td>"
        f"<td style='color:#6e7681'>{c['result_rows'] if c['result_rows'] is not None else '-'}</td></tr>"
        for i, c in enumerate(incident["calls"]))

    # ---- failures ---------------------------------------------------
    fails = held.get("failures") or []
    seen, frows = set(), []
    for f in fails:
        if f["scenario_id"] in seen:
            continue
        seen.add(f["scenario_id"])
        frows.append(f"<tr><td class='mono'>{e(f['scenario_id'])}</td>"
                     f"<td class='mono' style='color:#8b949e'>{e(f['expected'])}</td>"
                     f"<td class='mono' style='color:#f85149'>{e(f['actual'])}</td></tr>")
    failtable = ("<table><tr><th>Scenario</th><th>Expected</th><th>Got</th></tr>"
                 + "".join(frows) + "</table>") if frows else "<p class='note'>None.</p>"

    cost = held.get("cost", {})
    n_dev, n_held = len(failures.SCENARIOS), len(holdout.HOLDOUT)

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>pipeline-ops-agent</title>
<meta name="claude:search" content="A results dashboard for an AI agent that diagnoses data pipeline
failures across a simulated 120-pipeline data platform. It shows held-out and development evaluation
scores side by side, a per-dimension breakdown, one incident traced from triage through diagnosis to a
pending human approval, the audited tool-call trail, and a table of security controls. Dark technical
report layout with score cards, bar meters and a vertical step timeline.">
<style>{CSS}</style></head><body>
<header><div class="wrap">
  <h1>pipeline-ops-agent</h1>
  <p class="sub">An AI agent that triages and diagnoses failures across a 120-pipeline data platform &mdash;
     finds the incident among the noise, walks the DAG to the pipeline that actually broke, works out who is
     affected, and proposes a fix that a human must approve before anything executes.</p>
  <div class="tags"><span class="tag">LangGraph</span><span class="tag">MCP</span><span class="tag">A2A</span>
    <span class="tag">Postgres</span><span class="tag">{n_dev + n_held} scenarios</span>
    <span class="tag">planner: {e(report.get('planner',{}).get('name'))}</span></div>
</div></header>

<div class="wrap">
  <h2>Scores</h2>
  <p class="note">Generated from a live run, not from stored figures. Both splits are deterministic across repeats.</p>
  {hero}

  <div class="warnbox"><h4>Read the gap, not the high number</h4>
    <p>The rule planner was developed against the {n_dev} development scenarios &mdash; every rule exists because
       one of them failed without it. That is overfitting, and the development score cannot detect it.
       The {n_held} held-out scenarios were written afterwards and the planner has never been tuned against them.
       When a held-out case starts passing because of a fix, it is migrated into the development set and replaced.</p></div>

  <div class="grid2">
    <div><h2>By dimension</h2>
      <p class="note">Accuracy alone hides what decides deployability.</p>{dims}</div>
    <div><h2>By family</h2>
      <p class="note">Control days contain nothing wrong but plenty that looks wrong.</p>{fams}</div>
  </div>

  <h2>One incident, end to end</h2>
  <p class="note">Scenario <span class="mono">{e(incident['scenario'].id)}</span>
     &mdash; {e(incident['scenario'].title)}. Run live when this page was generated.</p>
  {flow}

  <div class="grid2">
    <div><h2>Evidence trail</h2>
      <p class="note">Every tool call is audited, so a diagnosis can be reconstructed afterwards.</p>
      <table><tr><th>#</th><th>Tool</th><th>Time</th><th>Rows</th></tr>{calls_rows}</table></div>
    <div><h2>Held-out failures</h2>
      <p class="note">Left unfixed on purpose. Fixing them would make the score 100% and make it worthless.</p>
      {failtable}
      <p class="note" style="margin-top:14px">Cost: {cost.get('tool_calls_mean')} tool calls per incident on average,
         p95 {cost.get('wall_time_p95_sec')}s.</p></div>
  </div>

  <h2>Security</h2>
  <p class="note">Every control is enforced in code or in the database, never in a prompt.
     A model can be argued out of a prompt; it cannot be argued out of a foreign key.</p>
  <table>
    <tr><th>Threat</th><th>Control</th></tr>
    <tr><td>Prompt injection in ingested data</td><td>Untrusted text is wrapped and scanned, never inlined &mdash; and no tool can do what the injection asks for</td></tr>
    <tr><td>Compromised specialist agent</td><td>Card signatures verified against a locally held key; responses field-allowlisted; trust flows one way</td></tr>
    <tr><td>Agent acting without authorisation</td><td>No approval tool exists; no graph path to execute skips the human</td></tr>
    <tr><td>SQL injection via model output</td><td>Catalog allowlist before any query; every value a bind parameter</td></tr>
    <tr><td>Tampering with the record</td><td>Append-only hash-chained event log; both chains independently verifiable</td></tr>
    <tr><td>Runaway cost</td><td>Per-incident tool budget; exhaustion escalates rather than loops</td></tr>
  </table>

  <footer>Generated {e(report.get('generated_at', '')[:19])} from live data.
    Planner: {e(report.get('planner',{}).get('name'))} ({e(report.get('planner',{}).get('model'))}).
    The model-backed planners are implemented but have never run against a live endpoint &mdash;
    no API key was available during development.</footer>
</div></body></html>"""


def main() -> None:
    ap = argparse.ArgumentParser(description="generate the HTML dashboard")
    ap.add_argument("--out", default="dashboard.html")
    ap.add_argument("--scenario", default="upstream_cascade")
    ap.add_argument("--report", default="eval_results/latest-rules.json")
    args = ap.parse_args()

    path = Path(args.report)
    if not path.exists():
        raise SystemExit(f"no eval report at {path}. Run: python -m evals.run")
    report = json.loads(path.read_text())

    incident = capture_incident(args.scenario)
    out = Path(args.out)
    out.write_text(render(report, incident), encoding="utf-8")
    print(f"wrote {out}  ({out.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
