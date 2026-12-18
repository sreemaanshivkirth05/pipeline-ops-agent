"""Approve the way a person does: with their own token.

Tests used to approve by calling ops.record_action_event(..., 'approved',
<any username>). That was audit finding F1: anyone holding a database
connection could approve as anyone. Migration 008 closed that path, so
tests now go through the same function a human does.
"""

from __future__ import annotations

from ops import approve as approve_cli


def token_for(username: str, ttl_hours: float = 1) -> str:
    """A short-lived token for a seeded approver (admin connection)."""
    return approve_cli.issue_token(username, ttl_hours, label="test")


def decide_as(action_id: int, username: str, approve: bool = True,
              note: str | None = None) -> int:
    code, _, _ = approve_cli.decide_detailed(action_id, approve,
                                             token_for(username), note)
    return code


def approve_as(action_id: int, username: str, note: str | None = None) -> None:
    """Approve, or raise with the database's reason for refusing."""
    code, message, _ = approve_cli.decide_detailed(action_id, True,
                                                   token_for(username), note)
    if code != approve_cli.OK:
        raise RuntimeError(message)
