"""
Human approval CLI. Deliberately NOT an MCP tool.

This is the other half of the permission boundary. The agent can
propose; only a person can approve, and they do it here. If approval
were exposed as a tool, every other control in the system would be
decorative -- an agent that can approve its own work is an agent with
unrestricted write access and extra steps.

    python -m ops.approve --list
    python -m ops.approve --show 7
    python -m ops.approve --approve 7                 # token from APPROVER_TOKEN or a prompt
    python -m ops.approve --reject 7 --note "wrong partition"
    python -m ops.approve --approve 7 --as priya.raman   # also assert who the token is
    python -m ops.approve --whoami
    python -m ops.approve --verify-chain

    # admin (base PG* connection)
    python -m ops.approve --issue-token priya.raman [--ttl-hours 720]
    python -m ops.approve --revoke-tokens priya.raman

    # executor sweeps
    python -m ops.approve --expire-stale
    python -m ops.approve --recover-stale

IDENTITY
--------
Who approves is proven by a personal token, verified inside
ops.decide_action, not taken from a username typed here (F1 in
docs/BATCH1_SECURITY.md). The token is read from APPROVER_TOKEN (or
APPROVER_TOKEN_FILE) or prompted for. It is never accepted as a command
line argument, because shell history and `ps` would keep a copy.

Authority is checked against ops.approvers, in the database: an
engineer whose max_risk is 'low' cannot approve a high-risk destructive
backfill, whatever this CLI does.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import sys
import textwrap

import psycopg

from warehouse import db, settings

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


# Return codes, shared with the live console.
OK, NOT_ACTIONABLE, REFUSED, EXPIRED = 0, 1, 2, 4


def read_token() -> str | None:
    """The approver's token, from the environment or a prompt."""
    token = settings.get("APPROVER_TOKEN")
    if token:
        return token.strip()
    if _interactive():
        return getpass.getpass("approver token: ").strip() or None
    return None


def _interactive() -> bool:
    """True only for a real terminal a person is typing into.

    isatty() alone is not enough. On Windows the NUL device reports as
    a TTY, and getpass reads the console directly rather than stdin, so
    a script with no token would block on a prompt nobody can see. A
    real console also has a size, and NUL does not.
    """
    if not sys.stdin.isatty():
        return False
    try:
        os.get_terminal_size(sys.stdin.fileno())
    except (OSError, ValueError):
        return False
    return True


def whoami(token: str) -> str | None:
    """Which approver a token belongs to, or None. Checked in SQL."""
    with db.as_role("approver"):
        rows = db.query("SELECT ops.approver_for_token(%s) AS u", (token,))
    return rows[0]["u"] if rows else None


def decide_detailed(action_id: int, approve: bool, token: str | None,
                    note: str | None = None,
                    claimed_username: str | None = None) -> tuple[int, str, str | None]:
    """Approve or reject as the approver the token identifies.

    Returns (code, message, actor). `claimed_username` is an optional
    assertion ("I am priya.raman"). When it does not match the token,
    the decision is refused. It never grants anything: identity comes
    from the token alone.
    """
    if not token:
        return (REFUSED, "an approver token is required (set APPROVER_TOKEN or "
                "enter it at the prompt); approvals must be attributable to a person",
                None)

    if claimed_username is not None and whoami(token) != claimed_username:
        return REFUSED, f"the token does not belong to {claimed_username!r}", None

    decision = "approve" if approve else "reject"
    try:
        with db.as_role("approver"):
            row = db.query("SELECT * FROM ops.decide_action(%s,%s,%s,%s)",
                           (action_id, decision, token, note))[0]
    except psycopg.Error as exc:
        msg = (getattr(exc.diag, "message_primary", None) or str(exc)).strip()
        if "unknown action_id" in msg or "already" in msg:
            return NOT_ACTIONABLE, msg, None
        return REFUSED, msg, None

    if row["outcome"] == "expired":
        return (EXPIRED, f"action {action_id} had expired before a decision; it was "
                "marked expired and the incident escalated. Ask for a fresh proposal.",
                row["actor"])
    return OK, f"action {action_id} {row['outcome']} by {row['actor']}", row["actor"]


def decide(action_id: int, approve: bool, token: str | None,
           note: str | None = None, claimed_username: str | None = None) -> int:
    """decide_detailed, printed for a terminal."""
    code, message, _ = decide_detailed(action_id, approve, token, note, claimed_username)
    print(f"REFUSED: {message}" if code == REFUSED else message)
    if code == OK and approve:
        print(f"execute it with: execute_approved_action({action_id})")
    return code


def issue_token(username: str, ttl_hours: float = 720,
                label: str | None = None) -> str:
    """Create a personal approver token. Admin-only (base connection).

    The token is shown once. Only its SHA-256 is stored.
    """
    token = "poa_" + secrets.token_urlsafe(32)
    db.query("SELECT ops.issue_approver_token(%s,%s,make_interval(secs => %s),%s)",
             (username, token, float(ttl_hours) * 3600, label))
    return token


def revoke_tokens(username: str) -> int:
    return db.execute(
        "UPDATE ops.approver_credentials SET revoked_at=now() "
        "WHERE username=%s AND revoked_at IS NULL", (username,))


def sweep() -> tuple[int, int]:
    """Expire stale proposals and recover crashed executions."""
    with db.as_role("executor"):
        expired = db.query("SELECT ops.expire_stale_actions() AS n")[0]["n"]
        recovered = db.query("SELECT ops.recover_stale_executions() AS n")[0]["n"]
    return expired, recovered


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
    ap.add_argument("--as", dest="username", metavar="USERNAME",
                    help="assert who the token belongs to; refused on mismatch")
    ap.add_argument("--note", default=None)
    ap.add_argument("--whoami", action="store_true")
    ap.add_argument("--issue-token", metavar="USERNAME")
    ap.add_argument("--ttl-hours", type=float, default=720)
    ap.add_argument("--revoke-tokens", metavar="USERNAME")
    ap.add_argument("--expire-stale", action="store_true")
    ap.add_argument("--recover-stale", action="store_true")
    ap.add_argument("--verify-chain", action="store_true")
    args = ap.parse_args()

    settings.enforce("approval cli")

    if args.verify_chain:
        with db.as_role("approver"):
            return verify_chain()
    if args.issue_token:
        token = issue_token(args.issue_token, args.ttl_hours, label="cli")
        print(f"token for {args.issue_token} (shown once; store it in a secret manager):")
        print(token)
        return OK
    if args.revoke_tokens:
        print(f"revoked {revoke_tokens(args.revoke_tokens)} token(s)")
        return OK
    if args.expire_stale or args.recover_stale:
        expired, recovered = sweep()
        print(f"expired {expired} stale proposal(s); "
              f"recovered {recovered} stale execution(s) as outcome-unknown")
        return OK
    if args.whoami:
        token = read_token()
        who = whoami(token) if token else None
        print(who or "token not recognised (unknown, expired or revoked)")
        return OK if who else REFUSED
    if args.show is not None:
        with db.as_role("approver"):
            show(args.show)
        return OK
    if args.approve is not None or args.reject is not None:
        return decide(args.approve or args.reject,
                      approve=args.approve is not None, token=read_token(),
                      note=args.note, claimed_username=args.username)
    with db.as_role("approver"):
        list_pending()
    return OK


if __name__ == "__main__":
    raise SystemExit(main())
