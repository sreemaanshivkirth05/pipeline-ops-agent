"""
Impact Analyst: how much does this incident actually cost?

Owned by the analytics team in the same way the schema analyst is owned
by analytics engineering: they know which dashboards matter, which
exports have contractual deadlines, and which ML features block
checkout. That knowledge changes faster than the pipeline-ops codebase
does, which is the argument for calling it rather than copying it.

It answers a different question from the orchestrator's own
get_affected_consumers. That tool asks "what is downstream". This agent
asks "how bad is that", and applies weightings the owning team can
change without a pipeline-ops deploy.
"""

from __future__ import annotations

from datetime import date

from a2a.card import Skill
from a2a.server import A2AAgent
from warehouse import db

# The owning team's weighting, not the caller's.
KIND_WEIGHT = {"api": 5.0, "reverse_etl": 4.0, "ml_feature": 3.5,
               "report": 2.5, "dashboard": 1.5}
TIER_WEIGHT = {"tier_1": 6.0, "tier_2": 2.5, "tier_3": 1.0}
EXTERNAL_MULTIPLIER = 3.0


class ImpactAnalyst(A2AAgent):
    agent_id = "impact-analyst"
    name = "Business Impact Analyst"
    description = ("Scores the business cost of a pipeline incident from "
                   "downstream consumers, their criticality and whether "
                   "they are customer-facing.")
    version = "1.0.2"

    def skills(self) -> list[Skill]:
        return [Skill(
            id="assess_business_impact",
            name="Assess business impact",
            description=("Given an affected pipeline, return a weighted "
                         "impact score, external exposure and a severity "
                         "hint."),
            tags=["impact", "severity", "business"],
            examples=['{"pipeline_name": "orders__mart__fct_orders"}'],
        )]

    def handle(self, payload: dict) -> tuple[dict, str]:
        pipeline = payload.get("pipeline_name")
        if not pipeline:
            raise ValueError("pipeline_name is required")

        # Validate against the catalog. A specialist is a service with
        # database access, so it allowlists its inputs exactly as the
        # MCP server does -- being 'internal' is not a security model.
        known = db.query(
            "SELECT 1 FROM meta.pipeline_definitions WHERE pipeline_name=%s",
            (pipeline,))
        if not known:
            raise ValueError(f"unknown pipeline: {pipeline}")

        consumers = db.query(
            """SELECT consumer_id, consumer_name, kind, criticality,
                      weekly_viewers, is_external, owner_team, via_pipeline
               FROM   meta.affected_consumers(%s)""", (pipeline,))

        score = 0.0
        for c in consumers:
            w = (KIND_WEIGHT.get(c["kind"], 1.0)
                 * TIER_WEIGHT.get(c["criticality"], 1.0))
            if c["is_external"]:
                w *= EXTERNAL_MULTIPLIER
            # Viewers matter sublinearly: a dashboard with 300 viewers
            # is not 300x a dashboard with one, but it is worse.
            w *= 1.0 + min(c["weekly_viewers"], 500) / 250.0
            score += w

        external = [c for c in consumers if c["is_external"]]
        revenue_path = any(
            "revenue" in c["consumer_name"].lower()
            or "settlement" in c["consumer_name"].lower()
            or "finance" in c["consumer_name"].lower()
            for c in consumers)

        if external or revenue_path:
            severity = "sev1"
        elif any(c["criticality"] == "tier_1" for c in consumers):
            severity = "sev1"
        elif consumers:
            severity = "sev2"
        else:
            severity = "sev3"

        data = {
            "impact_score": round(score, 2),
            "external_exposure": bool(external),
            "affected_consumer_count": len(consumers),
            "revenue_path": revenue_path,
            "severity_hint": severity,
            "top_consumers": [
                {"consumer_id": c["consumer_id"], "name": c["consumer_name"],
                 "kind": c["kind"], "criticality": c["criticality"],
                 "is_external": c["is_external"],
                 "weekly_viewers": c["weekly_viewers"],
                 "owner_team": c["owner_team"]}
                for c in consumers[:5]
            ],
            "confidence": 0.86 if consumers else 0.5,
            "analysis_notes": (
                f"{len(consumers)} consumer(s), {len(external)} external. "
                f"Weighted score {round(score, 2)} as of {date.today()}."
            ),
        }
        summary = (f"impact {round(score, 2)}, "
                   f"{len(external)} external consumer(s), hint {severity}")
        return data, summary
