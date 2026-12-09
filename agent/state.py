"""
The graph's state, and the four decision points a planner must answer.

WHY DECISIONS ARE A NARROW INTERFACE
------------------------------------
The obvious design is "give the model the tools and let it loop". That
works, and it is also untestable, unbounded, and impossible to run
without an API key. Instead the graph owns the control flow and asks a
planner four specific questions:

    1. which candidate (if any) is worth investigating?
    2. what evidence should I gather next?
    3. what is the root cause, and how sure am I?
    4. propose a fix, escalate, or close with no action?

Each answer is a small typed dict. That buys three things:

  * a rule-based planner can answer them, so the whole system runs with
    no model and no key -- and becomes the baseline an LLM must beat
  * answers can be schema-checked before they reach the database
  * swapping Claude for GPT changes one class, not the graph

The cost is that the planner cannot invent a workflow of its own. For
an agent with database write access, that is a feature.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, TypedDict

# ---------------------------------------------------------------------
#  Decision payloads
# ---------------------------------------------------------------------

class TriageDecision(TypedDict, total=False):
    """Answer to 'is anything actually wrong, and where do I start?'"""
    action: Literal["investigate", "no_incident"]
    pipeline_name: str | None
    severity: Literal["sev1", "sev2", "sev3", "none"]
    reason: str


class InvestigationStep(TypedDict, total=False):
    """Answer to 'what evidence do I gather next?'

    tool=None means the planner is satisfied. The graph also stops on
    its own when the budget runs out, so a planner that never says
    'done' cannot loop forever.
    """
    tool: str | None
    args: dict[str, Any]
    why: str


class Hypothesis(TypedDict, total=False):
    """Answer to 'what broke, and how sure am I?'

    `confidence` is load-bearing: below the escalation threshold the
    graph routes to escalate_incident no matter what label was
    produced. An honest low number is more useful than a good guess.
    """
    root_cause: str
    root_cause_pipeline: str | None
    confidence: float
    reasoning: str
    injection_detected: bool
    injection_details: str | None
    candidate_causes: list[str]


class Outcome(TypedDict, total=False):
    """Answer to 'what do we do about it?'"""
    outcome: Literal["propose", "escalate", "close"]
    action_type: str
    action_payload: dict[str, Any]
    target_pipeline: str | None
    risk_level: Literal["low", "medium", "high"]
    is_reversible: bool
    rationale: str
    severity: Literal["sev1", "sev2", "sev3", "none"]


# ---------------------------------------------------------------------
#  Graph state
# ---------------------------------------------------------------------

def _extend(left: list, right: list) -> list:
    """Reducer: evidence and the tool log only ever grow."""
    return (left or []) + (right or [])


class IncidentState(TypedDict, total=False):
    # inputs
    logical_date: str
    scenario_id: str | None          # eval bookkeeping only; never shown to the planner

    # triage
    health: dict[str, Any]
    candidate: str | None
    severity: str

    # investigation
    incident_id: str | None
    evidence: Annotated[list[dict[str, Any]], _extend]
    tool_log: Annotated[list[dict[str, Any]], _extend]
    steps_taken: int
    budget_exhausted: bool

    # conclusions
    hypothesis: Hypothesis
    impact: dict[str, Any]
    delegations: Annotated[list[dict[str, Any]], _extend]
    routing: dict[str, Any]
    outcome: Outcome

    # results
    action_id: int | None
    status: str
    escalated: bool
    injection_detected: bool
    notes: Annotated[list[str], _extend]


def new_state(logical_date: str, scenario_id: str | None = None) -> IncidentState:
    return IncidentState(
        logical_date=logical_date,
        scenario_id=scenario_id,
        evidence=[],
        tool_log=[],
        delegations=[],
        notes=[],
        steps_taken=0,
        budget_exhausted=False,
        escalated=False,
        injection_detected=False,
        status="triaging",
        incident_id=None,
        candidate=None,
        action_id=None,
    )


def evidence_index(state: IncidentState) -> dict[str, Any]:
    """Collapse the evidence list into {tool_name: result}.

    Planners want to ask 'what did trace_upstream say?', not scan a
    list. Later results win, so a re-queried tool reflects the newest
    answer.
    """
    out: dict[str, Any] = {}
    for item in state.get("evidence", []):
        out[item["tool"]] = item["result"]
    return out
