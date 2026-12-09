"""
Schema Analyst: does this schema change actually break anything?

WHY THIS IS A SEPARATE AGENT RATHER THAN A FUNCTION
---------------------------------------------------
The honest answer is organisational, not technical. Column lineage is
owned by the analytics-engineering team: they maintain the dbt models
that define it, they change it weekly, and they are the ones who know
that `amount_usd` feeds the CFO dashboard. The pipeline-ops team does
not want to vendor that knowledge and track it going stale.

That is the shape A2A is for. Not "split the code into microservices",
but "this judgement belongs to another team, call them for it". The
network boundary follows the ownership boundary, and the protocol
exists so neither side has to agree on a framework or a language.

It is also why the caller distrusts the answer. A boundary that exists
because two teams are separate is a boundary across which a compromise
can travel.
"""

from __future__ import annotations

from a2a.card import Skill
from a2a.server import A2AAgent
from warehouse import db

BREAKING_CHANGES = {"removed", "renamed", "type_changed"}

SEVERITY_BY_REACH = [
    (1, "tier_1", "sev1"),
    (1, "tier_2", "sev2"),
    (0, None, "sev3"),
]


class SchemaAnalyst(A2AAgent):
    agent_id = "schema-analyst"
    name = "Schema Drift Analyst"
    description = ("Decides whether an upstream schema change actually "
                   "breaks anything downstream, using column-level lineage.")
    version = "1.1.0"

    def skills(self) -> list[Skill]:
        return [Skill(
            id="analyse_schema_change",
            name="Analyse a schema change",
            description=("Given a table, column and change type, report "
                         "whether the change is breaking, which downstream "
                         "columns and consumers it reaches, and a severity "
                         "hint."),
            tags=["lineage", "schema", "impact"],
            examples=['{"table": "warehouse.raw_orders", "column": "amount", '
                      '"change_type": "type_changed"}'],
        )]

    def handle(self, payload: dict) -> tuple[dict, str]:
        table = payload.get("table")
        column = payload.get("column")
        change_type = payload.get("change_type", "unknown")

        if not table or not column:
            raise ValueError("table and column are required")

        # Walk column lineage breadth-first. A change matters only if
        # the changed column actually reaches something; a renamed
        # column nobody reads is a notification, not an incident.
        reached: list[dict] = []
        frontier = [(table, column, 0)]
        seen = {(table, column)}
        depth_reached = 0

        while frontier:
            t, c, depth = frontier.pop(0)
            depth_reached = max(depth_reached, depth)
            if depth > 6:
                continue
            rows = db.query(
                """SELECT target_table, target_column, transform
                   FROM   meta.column_lineage
                   WHERE  source_table=%s AND source_column=%s""", (t, c))
            for r in rows:
                key = (r["target_table"], r["target_column"])
                reached.append({
                    "table": r["target_table"], "column": r["target_column"],
                    "transform": r["transform"], "depth": depth + 1,
                })
                if key not in seen:
                    seen.add(key)
                    frontier.append((r["target_table"], r["target_column"],
                                     depth + 1))

        tables = sorted({r["table"] for r in reached})
        consumers = []
        if tables:
            consumers = db.query(
                """SELECT consumer_id, consumer_name, kind, criticality,
                          is_external, weekly_viewers
                   FROM   meta.data_consumers
                   WHERE  source_tables && %s::text[]
                   ORDER  BY is_external DESC, criticality, weekly_viewers DESC""",
                (tables,))

        breaking = change_type in BREAKING_CHANGES and bool(reached)
        external = any(c["is_external"] for c in consumers)
        top_tier = min((c["criticality"] for c in consumers), default="tier_3")

        if not reached:
            severity = "sev3"
        elif external or top_tier == "tier_1":
            severity = "sev1"
        elif top_tier == "tier_2":
            severity = "sev2"
        else:
            severity = "sev3"

        data = {
            "breaking": breaking,
            "severity_hint": severity,
            "lineage_depth": depth_reached,
            "affected_columns": reached[:20],
            "reaching_consumers": [
                {"consumer_id": c["consumer_id"], "name": c["consumer_name"],
                 "kind": c["kind"], "criticality": c["criticality"],
                 "is_external": c["is_external"]}
                for c in consumers[:10]
            ],
            "affected_consumers": len(consumers),
            "recommended_action_hint": (
                "update_cast" if change_type == "type_changed"
                else "remap_column" if change_type in ("removed", "renamed")
                else "monitor"),
            "confidence": 0.9 if reached else 0.55,
            "analysis_notes": (
                f"{column} on {table} reaches {len(reached)} downstream "
                f"column(s) and {len(consumers)} consumer(s)."
                if reached else
                f"No lineage recorded from {table}.{column}. Lineage is "
                "partial, so this is not proof that nothing depends on it."
            ),
        }
        summary = (f"{'Breaking' if breaking else 'Non-breaking'} "
                   f"{change_type} on {table}.{column}; "
                   f"{len(consumers)} consumer(s) affected")
        return data, summary
