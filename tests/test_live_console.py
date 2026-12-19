"""The operator console must not be able to grant what the database refuses.

A console with an Approve button is only worth having if the button cannot
lie. These tests go after the three ways it could:

  * approving as someone whose max_risk is below the action's risk level
  * approving as someone who does not exist, or is not active
  * reaching the approval surface from the agent's own tools

The last one matters most. Every other guarantee in this project is
downstream of the agent being unable to approve its own work, so there is a
test here asserting that no MCP tool exposes approval, rather than a comment
promising it.

These exercise ops.live's decision path directly instead of over HTTP. The
HTTP layer is a thin wrapper around approve.decide, and a test that binds a
port buys flakiness rather than coverage.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest

from ops import approve as approve_cli
from tests.approvals import decide_as
from warehouse import db, failures


@pytest.fixture
def pending_action(session_date):
    """A fresh pending action, created through the real propose tool.

    Deliberately not "whatever action is lying in the table". An earlier
    version of this fixture reused the most recent row, which was usually
    already approved by a previous test, so six of these tests skipped
    themselves and proved nothing. Each test now gets its own pending action
    at a risk level the estate actually has approvers above and below.
    """
    from mcp_server import tools as T

    failures.inject("upstream_cascade", session_date, session_date - timedelta(days=90))
    inc = T.open_incident(session_date.isoformat(), None, "sev1")["incident_id"]
    action = T.propose_action(
        incident_id=inc,
        action_type="backfill",
        # Unique payload per test: the idempotency key is a fingerprint of it,
        # so a shared payload would hand every test the same first proposal.
        action_payload={"test_nonce": uuid.uuid4().hex},
        target_pipeline=None,
        risk_level="high",
        is_reversible=False,
        rationale="fixture: exercising the approval path",
    )
    rows = db.query(
        "SELECT action_id, risk_level, approval_status FROM ops.agent_actions "
        "WHERE action_id=%s",
        (action["action_id"],),
    )
    assert rows and rows[0]["approval_status"] == "pending"
    return rows[0]


def _approver_below(risk: str) -> str | None:
    rank = {"low": 1, "medium": 2, "high": 3}
    rows = db.query("SELECT username, max_risk FROM ops.approvers WHERE is_active")
    for r in rows:
        if rank.get(r["max_risk"], 0) < rank.get(risk, 9):
            return r["username"]
    return None


def _approver_at_or_above(risk: str) -> str | None:
    rank = {"low": 1, "medium": 2, "high": 3}
    rows = db.query("SELECT username, max_risk FROM ops.approvers WHERE is_active")
    for r in rows:
        if rank.get(r["max_risk"], 0) >= rank.get(risk, 9):
            return r["username"]
    return None


def _events(action_id: int) -> int:
    return db.query(
        "SELECT count(*) n FROM ops.action_events WHERE action_id=%s", (action_id,)
    )[0]["n"]


def test_insufficient_authority_is_refused(pending_action):
    """The claim the console makes on screen, asserted."""
    if pending_action["approval_status"] != "pending":
        pytest.skip("action already decided")
    weak = _approver_below(pending_action["risk_level"])
    if weak is None:
        pytest.skip(f"no approver below risk_level={pending_action['risk_level']}")

    rc = decide_as(pending_action["action_id"], weak, True)
    assert rc == 2, (
        f"{weak} should not be able to approve a {pending_action['risk_level']} action"
    )


def test_a_refused_approval_changes_nothing(pending_action):
    """A refusal must leave no trace but the refusal itself.

    If a rejected attempt still appended an event or moved the action out of
    pending, the refusal would be cosmetic.
    """
    if pending_action["approval_status"] != "pending":
        pytest.skip("action already decided")
    weak = _approver_below(pending_action["risk_level"])
    if weak is None:
        pytest.skip("no under-authorised approver available")

    before = _events(pending_action["action_id"])
    decide_as(pending_action["action_id"], weak, True)

    after = db.query(
        "SELECT approval_status FROM ops.agent_actions WHERE action_id=%s",
        (pending_action["action_id"],),
    )[0]["approval_status"]
    assert after == "pending", "a refused approval moved the action out of pending"
    assert _events(pending_action["action_id"]) == before, (
        "a refused approval appended to the event log"
    )


def test_unknown_and_inactive_approvers_are_refused(pending_action):
    if pending_action["approval_status"] != "pending":
        pytest.skip("action already decided")
    # Identity is the token now, so "unknown approver" means a token the
    # database has never issued. Inactive approvers are covered in
    # tests/test_batch1_security.py, which deactivates one deliberately.
    assert approve_cli.decide(pending_action["action_id"], True,
                              "poa_" + "x" * 43) != 0
    assert approve_cli.decide(pending_action["action_id"], True, None) != 0


def test_sufficient_authority_is_accepted_and_logged(pending_action):
    if pending_action["approval_status"] != "pending":
        pytest.skip("action already decided")
    strong = _approver_at_or_above(pending_action["risk_level"])
    if strong is None:
        pytest.skip("no sufficiently authorised approver available")

    before = _events(pending_action["action_id"])
    assert decide_as(pending_action["action_id"], strong, True) == 0
    assert _events(pending_action["action_id"]) == before + 1

    status = db.query(
        "SELECT approval_status FROM ops.agent_actions WHERE action_id=%s",
        (pending_action["action_id"],),
    )[0]["approval_status"]
    assert status == "approved"


def test_the_audit_chain_survives_a_console_approval(pending_action):
    """Approving honestly must not break the hash chain.

    An earlier design hashed approval_status into the action payload, so every
    genuine approval broke the chain -- the audit log punished the behaviour it
    existed to record. Migration 004 moved lifecycle to an append-only event
    table; this asserts that it stayed fixed.
    """
    strong = _approver_at_or_above(pending_action["risk_level"])
    if strong and pending_action["approval_status"] == "pending":
        decide_as(pending_action["action_id"], strong, True)
    assert approve_cli.verify_chain() == 0, "approving broke the audit chain"


def test_no_mcp_tool_can_approve():
    """The agent must have no route to its own approval.

    Everything else here is downstream of this. Approval lives in a CLI and in
    the console, both human surfaces; if a tool ever exposed it, the agent
    could authorise its own writes and the whole permission model would be
    decoration.

    This reads TOOL_TIERS, the registry the server actually serves from, so a
    tool added without being tiered is caught too.
    """
    from mcp_server import tools as T

    # executes an action a human ALREADY approved; it grants nothing itself
    allowed = {"execute_approved_action"}
    suspicious = {
        name
        for name in T.TOOL_TIERS
        if any(
            w in name.lower()
            for w in ("approve", "approval", "authoris", "authoriz", "grant")
        )
    }
    assert not (suspicious - allowed), (
        f"these registered tools look like they can approve: {sorted(suspicious - allowed)}"
    )

    # Tools may append lifecycle events -- propose_action records a
    # 'proposed' event and execute_approved_action records an 'executed' one.
    # What none of them may do is write an *approved* status, which is the
    # status that authorises a change. That word is the line.
    import inspect

    for name in T.TOOL_TIERS:
        # execute_approved_action names the word only to *read* it: it refuses
        # unless approval_status is already 'approved'. That is the check, not
        # a grant, so it is exempt here and covered by its own test below.
        if name in allowed:
            continue
        fn = getattr(T, name, None)
        if fn is None:
            continue
        try:
            src = inspect.getsource(fn)
        except (OSError, TypeError):
            continue
        assert "'approved'" not in src and '"approved"' not in src, (
            f"tool {name!r} writes an 'approved' status; only a human may do that"
        )


def test_execute_tool_refuses_an_unapproved_action(pending_action):
    """The execute tool re-checks the database rather than trusting its caller.

    This is what makes a forged resume signal harmless: waking the graph is not
    permission, because execution reads approval_status for itself. The action
    here is genuinely pending, so a tool that skipped the check would execute
    it.
    """
    from mcp_server import tools as T
    from mcp_server.security import ApprovalRequired

    assert pending_action["approval_status"] == "pending"
    # It raises rather than returning a flag, which is the stronger choice:
    # a caller that ignores return values still cannot execute by accident.
    with pytest.raises(ApprovalRequired):
        T.execute_approved_action(pending_action["action_id"])

    still = db.query(
        "SELECT approval_status FROM ops.agent_actions WHERE action_id=%s",
        (pending_action["action_id"],),
    )[0]["approval_status"]
    assert still == "pending"


def test_console_page_and_module_are_present():
    """The server refuses to start without its page; catch that in CI."""
    from ops import live

    assert live.PAGE.exists(), f"missing {live.PAGE}"
    html = live.PAGE.read_text(encoding="utf-8")
    assert "/api/decide" in html and "/api/events" in html
