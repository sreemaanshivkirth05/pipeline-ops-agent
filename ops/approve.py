"""
Human approval CLI. Deliberately NOT an MCP tool.

This is the other half of the permission boundary. The agent can
propose; only a person can approve, and they do it here. If approval
were exposed as a tool, every other control in the system would be
decorative -- an agent that can approve its own work is an agent with
unrestricted write access and extra steps.

    python -m ops.approve --list
    python -m ops.approve --show 7
    python -m ops.approve --approve 7 --as priya.raman
    python -m ops.approve --reject 7 --as priya.raman --note "wrong partition"
    python -m ops.approve --verify-chain

Authority is checked against ops.approvers: an engineer whose max_risk
is 'low' cannot approve a high-risk destructive backfill, even by
passing their own username here.
"""

from __future__ import annotations

import argparse
import json
import textwrap

from warehouse import db
from mcp_server import security as sec

BAR = "-" * 74


def _fmt(a: dict) -> str:
    payload = json.dumps(a["action_payload"], indent=2)[:600]
    rationale = textwrap.fill(a["rationale"] or "", 70,
                              initial_indent="    ", subsequent_indent="    ")
    return (
        f"action #{a['action_id']}   incident {a['incident_id']}\n"
        f"  type        : {a['action_type']}\n"
        f"  target      : {a['target_pipeline'] or '-'}\n"
        f"  risk        : {a['risk_level']}"
        f"   reversible: {a['is_reversible']}\n"
        f"  status      : {a['approval_status']}\n"
        f"  proposed    : {a['proposed_at']:%Y-%m-%d %H:%M}"
        f" by {a['proposed_by']}\n"
        f"  rationale   :\n{rationale}\n"
        f"  payload     : {payload}"
    )


def list_pending() -> None:
    rows = db.query(
        """SELECT a.*, i.severity, i.root_cause_label, i.assigned_team
           FROM   ops.agent_actions a
           JOIN   ops.incidents i USING (incident_id)
           WHERE  a.approval_status='pending'
           ORDER  BY a.action_id""")
    if not rows:
        print("no pending actions")
        return
    print(f"{len(rows)} pending action(s)\n{BAR}")
    for a in rows:
        print(_fmt(a))
        print(f"  incident    : severity={a['severity']} "
              f"cause={a['root_cause_label']} team={a['assigned_team']}")
        print(BAR)


def show(action_id: int) -> None:
    rows = db.query("SELECT * FROM ops.agent_actions WHERE action_id=%s",
                    (action_id,))
    if not rows:
        print(f"no such action: {action_id}")
        return
    a = rows[0]
    print(_fmt(a))
    print(BAR)
    ev = db.query(
        """SELECT tool_name, called_at, duration_ms, result_rows, ok
           FROM   ops.tool_calls WHERE incident_id=%s ORDER BY call_id""",
        (a["incident_id"],))
    print(f"evidence trail: {len(ev)} tool call(s)")
    for e in ev:
        mark = " " if e["ok"] else "!"
        print(f"  {mark} {e['called_at']:%H:%M:%S}  {e['tool_name']:<28}"
              f"{e['duration_ms'] or 0:>5}ms  rows={e['result_rows']}")


def decide(action_id: int, username: str, approve: bool,
           note: str | None = None) -> int:
    rows = db.query("SELECT * FROM ops.agent_actions WHERE action_id=%s",
                    (action_id,))
    if not rows:
        print(f"no such action: {action_id}")
        return 1
    a = rows[0]

    if a["approval_status"] != "pending":
        print(f"action {action_id} is already '{a['approval_status']}'")
        return 1

    who = db.query("SELECT * FROM ops.approvers WHERE username=%s", (username,))
    if not who:
        print(f"unknown approver: {username}")
        return 1
    if not who[0]["is_active"]:
        print(f"approver {username} is not active")
        return 1

    if approve and not sec.approver_may(username, a["risk_level"]):
        print(f"REFUSED: {username} has max_risk='{who[0]['max_risk']}' "
              f"but this action is risk_level='{a['risk_level']}'.")
        print("Escalate to someone with higher authority on the team.")
        return 2

    status = "approved" if approve else "rejected"
    # Append a lifecycle event. The database re-checks authority inside
    # record_action_event, so this CLI cannot grant more than the
    # approver actually has even if the check above were removed.
    try:
        db.query("SELECT ops.record_action_event(%s,%s,%s,%s,'{}'::jsonb)",
                 (action_id, status, username, note))
    except Exception as exc:                          # noqa: BLE001
        print(f"REFUSED by database: {exc}")
        return 2
    if not approve:
        db.execute("UPDATE ops.incidents SET status='rejected' "
                   "WHERE incident_id=%s", (a["incident_id"],))

    print(f"action {action_id} {status} by {username}")
    if approve:
        print(f"execute it with: execute_approved_action({action_id})")
    return 0


def verify_chain() -> int:
    """Recompute both hash chains and report tampering.

    Two chains, two different questions:
      proposals -- was a proposal rewritten after the fact?
      events    -- was an approval or execution forged or removed?
    """
    a = db.query("SELECT * FROM ops.verify_audit_chain()")[0]
    e = db.query("SELECT * FROM ops.verify_event_chain()")[0]

    if a["ok"]:
        print(f"proposal chain intact  ({a['checked']} action(s))")
    else:
        print(f"PROPOSAL CHAIN BROKEN at action_id={a['first_bad_action_id']} "
              f"({a['checked']} checked)")
    if e["ok"]:
        print(f"event chain intact     ({e['checked']} event(s))")
    else:
        print(f"EVENT CHAIN BROKEN at event_id={e['first_bad_event_id']} "
              f"({e['checked']} checked)")

    if a["ok"] and e["ok"]:
        return 0
    print("\nA record was altered after it was written. Treat the log as "
          "untrustworthy from that point and investigate.")
    return 3


def main() -> int:
    ap = argparse.ArgumentParser(description="approve or reject agent actions")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--show", type=int, metavar="ACTION_ID")
    ap.add_argument("--approve", type=int, metavar="ACTION_ID")
    ap.add_argument("--reject", type=int, metavar="ACTION_ID")
    ap.add_argument("--as", dest="username", metavar="USERNAME")
    ap.add_argument("--note", default=None)
    ap.add_argument("--verify-chain", action="store_true")
    args = ap.parse_args()

    if args.verify_chain:
        return verify_chain()
    if args.show is not None:
        show(args.show); return 0
    if args.approve is not None or args.reject is not None:
        if not args.username:
            print("--as USERNAME is required: approvals must be attributable")
            return 1
        return decide(args.approve or args.reject, args.username,
                      approve=args.approve is not None, note=args.note)
    list_pending()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
