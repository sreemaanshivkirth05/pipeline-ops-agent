"""
The pipeline estate: 120 pipelines, 5 domains, 4 layers, 5 teams.

WHY SCALE CHANGES THE PROBLEM
-----------------------------
With 6 pipelines you can hand the agent the broken one. With 120 you
cannot, and the job becomes two jobs:

    TRIAGE    which of these 120 things actually matters right now?
    DIAGNOSE  why is that one broken?

Triage is the harder half and the half that toy projects skip. On a
normal day this estate has several pipelines that look mildly odd --
a cold-start pipeline with no baseline, a weekend dip, a planned
backfill running long. The agent must ignore those and find the one
that costs money.

THE SPINE
---------
Most pipelines are realistic filler. A handful form a named "revenue
spine" that failures are injected into, so incidents stay legible:

  customer__ingest__customers                      (crm-data)
      -> customer__stage__customers
          -> customer__mart__dim_customers
                                \\
  orders__ingest__orders                            (data-platform)
      -> orders__stage__orders                       (analytics-eng)
          -> orders__mart__fct_orders  <------------/   CROSS-TEAM EDGE
              -> orders__export__daily_revenue
              -> ml_features__mart__fraud_features   (ml-platform)

That cross-team edge is the point. When customer__ingest__customers
breaks, the alert fires on an analytics-eng pipeline, but the fix
belongs to crm-data. Getting that routing right is a real skill and
the evals grade it.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import date, timedelta

ESTATE_SEED = 20270101
RNG = random.Random(ESTATE_SEED)   # deterministic estate


# ---------------------------------------------------------------------
#  Teams
# ---------------------------------------------------------------------

TEAMS = [
    dict(team_name="data-platform", slack_channel="#data-platform-alerts",
         escalation_email="data-platform@example.com",
         timezone="America/Chicago", page_after_hours=True),
    dict(team_name="analytics-eng", slack_channel="#analytics-eng",
         escalation_email="analytics-eng@example.com",
         timezone="America/New_York", page_after_hours=True),
    dict(team_name="payments-eng", slack_channel="#payments-oncall",
         escalation_email="payments-eng@example.com",
         timezone="Europe/Dublin", page_after_hours=True),
    dict(team_name="crm-data", slack_channel="#crm-data",
         escalation_email="crm-data@example.com",
         timezone="America/Chicago", page_after_hours=False),
    dict(team_name="growth-analytics", slack_channel="#growth-analytics",
         escalation_email="growth@example.com",
         timezone="America/Los_Angeles", page_after_hours=False),
    dict(team_name="ml-platform", slack_channel="#ml-platform",
         escalation_email="ml-platform@example.com",
         timezone="Europe/Berlin", page_after_hours=True),
]

# page_after_hours=False on crm-data and growth-analytics is deliberate.
# A tier_1 incident whose owner does not take pages at 03:00 forces the
# agent to escalate differently, which is a routing decision with a
# right and a wrong answer.

ON_CALL_ENGINEERS = {
    "data-platform": ["Priya Raman", "Tom Beck", "Sofia Alvarez"],
    "analytics-eng": ["Dan Okafor", "Mei Lin", "Hugo Martins"],
    "payments-eng": ["Aoife Byrne", "Karl Jensen"],
    "crm-data": ["Ravi Shah", "Elena Petrova"],
    "growth-analytics": ["Jamal Carter", "Nina Rossi"],
    "ml-platform": ["Lukas Weber", "Yuki Tanaka", "Omar Haddad"],
}

DOMAIN_TEAM = {
    "orders": "analytics-eng",
    "payments": "payments-eng",
    "customer": "crm-data",
    "marketing": "growth-analytics",
    "ml_features": "ml-platform",
}

# Ingest is owned centrally by data-platform even when the downstream
# layers belong to a domain team. That split is how most companies
# actually work, and it is what makes ownership non-obvious.
INGEST_TEAM = "data-platform"


# ---------------------------------------------------------------------
#  Entities per domain
# ---------------------------------------------------------------------

ENTITIES = {
    "orders":      ["orders", "order_items", "carts", "returns",
                    "promotions", "shipments", "catalog"],
    "payments":    ["transactions", "settlements", "refunds", "chargebacks",
                    "payouts", "fx_rates", "disputes"],
    "customer":    ["customers", "addresses", "consents", "support_tickets",
                    "loyalty", "segments", "preferences"],
    "marketing":   ["ad_spend", "campaigns", "attribution", "email_events",
                    "web_sessions", "affiliates", "creatives"],
    "ml_features": ["order_features", "customer_features", "fraud_features",
                    "churn_features", "ltv_features", "recsys_features",
                    "propensity_features"],
}

MART_ENTITIES = {
    "orders":      ["fct_orders", "fct_order_items", "dim_products",
                    "fct_returns", "fct_shipments", "agg_orders_hourly"],
    "payments":    ["fct_transactions", "fct_settlements", "fct_refunds",
                    "dim_payment_methods", "fct_chargebacks", "agg_payouts"],
    "customer":    ["dim_customers", "fct_support", "dim_segments",
                    "fct_consents", "dim_addresses", "agg_loyalty"],
    "marketing":   ["fct_ad_spend", "fct_attribution", "dim_campaigns",
                    "fct_sessions", "agg_channel_perf", "fct_email"],
    "ml_features": ["fraud_features", "churn_features", "ltv_features",
                    "recsys_features", "propensity_features", "feature_registry"],
}

EXPORT_ENTITIES = {
    "orders":      ["daily_revenue", "ops_dashboard", "finance_extract", "sla_report"],
    "payments":    ["settlement_report", "recon_extract", "treasury_feed", "psp_audit"],
    "customer":    ["crm_sync", "support_dashboard", "consent_export", "nps_report"],
    "marketing":   ["spend_dashboard", "roas_report", "ads_sync", "exec_summary"],
    "ml_features": ["feature_store_sync", "model_monitor", "drift_report", "serving_cache"],
}


# ---------------------------------------------------------------------
#  Pipeline record
# ---------------------------------------------------------------------

@dataclass
class Pipeline:
    pipeline_name: str
    domain: str
    layer: str
    target_table: str
    schedule_cron: str
    sla_tier: str
    sla_minutes: int
    freshness_sla_hours: int
    owner_team: str
    upstream_pipelines: list[str] = field(default_factory=list)
    source_tables: list[str] = field(default_factory=list)
    typical_rows: int = 1000
    typical_duration_sec: int = 300
    created_on: date = date(2024, 1, 1)
    is_active: bool = True

    def as_row(self) -> tuple:
        return (
            self.pipeline_name, self.domain, self.layer, self.target_table,
            self.schedule_cron, self.sla_tier, self.sla_minutes,
            self.freshness_sla_hours, self.owner_team, self.upstream_pipelines,
            self.source_tables, self.typical_rows, self.typical_duration_sec,
            self.created_on, self.is_active,
        )


# Named spine members, referenced by the failure scenarios.
SPINE = {
    "cust_ingest":  "customer__ingest__customers",
    "cust_stage":   "customer__stage__customers",
    "cust_mart":    "customer__mart__dim_customers",
    "ord_ingest":   "orders__ingest__orders",
    "ord_stage":    "orders__stage__orders",
    "ord_mart":     "orders__mart__fct_orders",
    "ord_export":   "orders__export__daily_revenue",
    "pay_ingest":   "payments__ingest__settlements",
    "pay_mart":     "payments__mart__fct_settlements",
    "ml_mart":      "ml_features__mart__fraud_features",
}

# Physical tables that actually exist in `warehouse` (migration 001).
# Everything else is catalog-only, which is realistic: a data platform
# team has metadata for tables they cannot read directly.
PHYSICAL_TABLES = {
    "customer__ingest__customers": "warehouse.raw_customers",
    "orders__ingest__orders": "warehouse.raw_orders",
    "payments__ingest__settlements": "warehouse.raw_payments",
    "customer__mart__dim_customers": "warehouse.dim_customers",
    "orders__mart__fct_orders": "warehouse.fct_orders",
    "orders__export__daily_revenue": "warehouse.fct_daily_revenue",
}


def _cron(layer: str, idx: int) -> str:
    """Stagger schedules so layers run in dependency order."""
    base_hour = {"ingest": 2, "stage": 3, "mart": 4, "export": 5}[layer]
    minute = (idx * 7) % 60
    extra_hour = (idx * 7) // 60
    return f"{minute} {base_hour + extra_hour} * * *"


def _tier_for(domain: str, layer: str, entity: str) -> str:
    """Business criticality. Revenue and settlement paths are tier_1."""
    critical_entities = {
        "orders", "transactions", "settlements", "customers",
        "fct_orders", "fct_settlements", "dim_customers",
        "daily_revenue", "settlement_report", "fraud_features",
        "feature_store_sync", "treasury_feed", "finance_extract",
    }
    if entity in critical_entities:
        return "tier_1"
    if layer in ("mart", "export"):
        return "tier_2"
    if domain in ("orders", "payments"):
        return "tier_2"
    return "tier_3"


def build_estate(today: date | None = None) -> list[Pipeline]:
    """Generate all 120 pipelines, deterministically.

    The reseed is load-bearing, not tidiness. RNG is a module-level
    generator, so without it the first call consumes draws and every later
    call in the same process continues from the advanced state. Measured
    before this line existed: calling build_estate twice returned the same
    120 names but 87 different typical_rows, one of them 11x out.

    That matters because the database is seeded from one build and the
    scenarios generate healthy volumes from another. When the two disagree,
    fill_healthy_day writes row counts that do not match the seeded
    baselines, and the platform-health check reports most of the estate as
    spiking -- 79 of 120 in the case that exposed this. Triage is then
    swamped and the real incident is ranked below the noise, so the agent
    answers no_incident and the eval records a planner failure for what is
    actually a harness bug.

    It surfaced as test order dependence: test_scenarios has a fixture that
    calls build_estate, so anything running after it saw the second estate.
    """
    today = today or date.today()
    # Pure function of its inputs: same arguments, same estate, always.
    RNG.seed(ESTATE_SEED)
    pipelines: list[Pipeline] = []
    old = date(2024, 3, 1)

    for domain, entities in ENTITIES.items():
        domain_team = DOMAIN_TEAM[domain]

        # ---- ingest (7) --------------------------------------------
        for i, entity in enumerate(entities):
            name = f"{domain}__ingest__{entity}"
            tier = _tier_for(domain, "ingest", entity)
            pipelines.append(Pipeline(
                pipeline_name=name, domain=domain, layer="ingest",
                target_table=PHYSICAL_TABLES.get(name, f"warehouse.raw_{domain}_{entity}"),
                schedule_cron=_cron("ingest", i),
                sla_tier=tier,
                sla_minutes=20 + (i % 4) * 8,
                freshness_sla_hours=26,
                owner_team=INGEST_TEAM,
                upstream_pipelines=[],
                source_tables=[f"ext://{domain}/{entity}"],
                typical_rows=RNG.choice([350, 900, 1800, 4000, 7500, 22000]),
                typical_duration_sec=RNG.randint(120, 1100),
                created_on=old,
            ))

        # ---- stage (7) ---------------------------------------------
        for i, entity in enumerate(entities):
            name = f"{domain}__stage__{entity}"
            ups = [f"{domain}__ingest__{entity}"]
            # ~30% of stage models join a second entity, giving the DAG
            # width as well as depth.
            if i % 3 == 0 and len(entities) > 1:
                other = entities[(i + 2) % len(entities)]
                ups.append(f"{domain}__ingest__{other}")
            pipelines.append(Pipeline(
                pipeline_name=name, domain=domain, layer="stage",
                target_table=f"warehouse.stg_{domain}_{entity}",
                schedule_cron=_cron("stage", i),
                sla_tier=_tier_for(domain, "stage", entity),
                sla_minutes=15 + (i % 3) * 10,
                freshness_sla_hours=27,
                owner_team=domain_team,
                upstream_pipelines=ups,
                source_tables=[f"warehouse.raw_{domain}_{entity}"],
                typical_rows=RNG.choice([340, 880, 1750, 3900, 7300, 21000]),
                typical_duration_sec=RNG.randint(90, 700),
                created_on=old,
            ))

        # ---- mart (6) ----------------------------------------------
        for i, mart in enumerate(MART_ENTITIES[domain]):
            name = f"{domain}__mart__{mart}"
            ups = [f"{domain}__stage__{entities[i % len(entities)]}",
                   f"{domain}__stage__{entities[(i + 1) % len(entities)]}"]
            pipelines.append(Pipeline(
                pipeline_name=name, domain=domain, layer="mart",
                target_table=PHYSICAL_TABLES.get(name, f"warehouse.{mart}"),
                schedule_cron=_cron("mart", i),
                sla_tier=_tier_for(domain, "mart", mart),
                sla_minutes=20 + (i % 3) * 15,
                freshness_sla_hours=28,
                owner_team=domain_team,
                upstream_pipelines=ups,
                source_tables=[f"warehouse.stg_{domain}_{e}" for e in entities[:2]],
                typical_rows=RNG.choice([300, 850, 1700, 3800, 7000, 19000]),
                typical_duration_sec=RNG.randint(150, 900),
                created_on=old,
            ))

        # ---- export (4) --------------------------------------------
        for i, exp in enumerate(EXPORT_ENTITIES[domain]):
            name = f"{domain}__export__{exp}"
            marts = MART_ENTITIES[domain]
            ups = [f"{domain}__mart__{marts[i % len(marts)]}"]
            pipelines.append(Pipeline(
                pipeline_name=name, domain=domain, layer="export",
                target_table=PHYSICAL_TABLES.get(name, f"warehouse.exp_{domain}_{exp}"),
                schedule_cron=_cron("export", i),
                sla_tier=_tier_for(domain, "export", exp),
                sla_minutes=10 + (i % 2) * 10,
                freshness_sla_hours=29,
                owner_team=domain_team,
                upstream_pipelines=ups,
                source_tables=[f"warehouse.{marts[i % len(marts)]}"],
                typical_rows=RNG.choice([1, 1, 500, 1200]),
                typical_duration_sec=RNG.randint(60, 400),
                created_on=old,
            ))

    by_name = {p.pipeline_name: p for p in pipelines}

    # ---- rewire the spine, including the cross-team edges -----------
    # These overrides are what make failures legible and routing hard.
    by_name[SPINE["cust_stage"]].upstream_pipelines = [SPINE["cust_ingest"]]
    by_name[SPINE["cust_mart"]].upstream_pipelines = [SPINE["cust_stage"]]
    by_name[SPINE["ord_stage"]].upstream_pipelines = [SPINE["ord_ingest"]]

    # CROSS-DOMAIN: the orders fact table joins the customer dimension.
    # Owner is analytics-eng, but one parent belongs to crm-data.
    by_name[SPINE["ord_mart"]].upstream_pipelines = [
        SPINE["ord_stage"], SPINE["cust_mart"],
    ]
    by_name[SPINE["ord_mart"]].source_tables = [
        "warehouse.stg_orders_orders", "warehouse.dim_customers",
    ]

    by_name[SPINE["ord_export"]].upstream_pipelines = [SPINE["ord_mart"]]

    # CROSS-DOMAIN: ML features read the orders fact table.
    # ml-platform gets paged for an analytics-eng problem.
    by_name[SPINE["ml_mart"]].upstream_pipelines = [
        SPINE["ord_mart"], "ml_features__stage__fraud_features",
    ]
    by_name[SPINE["ml_mart"]].source_tables = [
        "warehouse.fct_orders", "warehouse.stg_ml_features_fraud_features",
    ]

    # Give the spine realistic volumes that match the seeded business data.
    spine_rows = {
        SPINE["cust_ingest"]: 350, SPINE["cust_stage"]: 350,
        SPINE["cust_mart"]: 350,
        SPINE["ord_ingest"]: 4000, SPINE["ord_stage"]: 4000,
        SPINE["ord_mart"]: 4000, SPINE["ord_export"]: 1,
        SPINE["pay_ingest"]: 3680, SPINE["pay_mart"]: 3680,
        SPINE["ml_mart"]: 4000,
    }
    for name, rows in spine_rows.items():
        by_name[name].typical_rows = rows
        by_name[name].sla_tier = "tier_1"

    # ---- cold-start pipelines --------------------------------------
    # 9 pipelines created in the last 5-13 days. They have too little
    # history for a 30-day baseline, and the same-weekday baseline has
    # at most one sample. An agent that alerts on these is producing
    # cold-start false positives -- a real and very common bug.
    cold = RNG.sample([p for p in pipelines
                       if p.layer in ("stage", "mart")
                       and p.pipeline_name not in SPINE.values()], 9)
    for i, p in enumerate(cold):
        p.created_on = today - timedelta(days=5 + i)

    # ---- a few deactivated pipelines -------------------------------
    # Inactive pipelines stop producing runs. If the agent does not check
    # is_active it will report them as failing every single day.
    for p in RNG.sample([p for p in pipelines
                         if p.sla_tier == "tier_3"
                         and p.pipeline_name not in SPINE.values()], 4):
        p.is_active = False

    return pipelines


# ---------------------------------------------------------------------
#  Downstream consumers (blast radius)
# ---------------------------------------------------------------------

def build_consumers() -> list[dict]:
    """Dashboards, ML features and syncs that read the warehouse.

    Note `is_external`: a customer-facing API breaking is worse than an
    internal dashboard breaking, even at the same tier. The agent should
    rank by that, and the data has to make it possible.
    """
    return [
        dict(consumer_id="dash-cfo-revenue", consumer_name="CFO Daily Revenue",
             kind="dashboard", source_tables=["warehouse.fct_daily_revenue",
                                              "warehouse.fct_orders"],
             owner_team="analytics-eng", criticality="tier_1",
             weekly_viewers=48, is_external=False,
             notes="Reviewed in Monday exec meeting"),
        dict(consumer_id="dash-ops-orders", consumer_name="Ops Order Health",
             kind="dashboard", source_tables=["warehouse.fct_orders",
                                              "warehouse.agg_orders_hourly"],
             owner_team="analytics-eng", criticality="tier_2",
             weekly_viewers=310, is_external=False, notes=None),
        dict(consumer_id="ml-fraud-scoring", consumer_name="Fraud Scoring Model",
             kind="ml_feature", source_tables=["warehouse.fraud_features",
                                               "warehouse.fct_orders"],
             owner_team="ml-platform", criticality="tier_1",
             weekly_viewers=0, is_external=True,
             notes="Blocks checkout on stale features; customer-facing"),
        dict(consumer_id="ml-churn", consumer_name="Churn Model",
             kind="ml_feature", source_tables=["warehouse.churn_features",
                                               "warehouse.dim_customers"],
             owner_team="ml-platform", criticality="tier_2",
             weekly_viewers=0, is_external=False, notes=None),
        dict(consumer_id="retl-crm-sync", consumer_name="Salesforce CRM Sync",
             kind="reverse_etl", source_tables=["warehouse.dim_customers",
                                                "warehouse.exp_customer_crm_sync"],
             owner_team="crm-data", criticality="tier_2",
             weekly_viewers=0, is_external=True,
             notes="Writes back to Salesforce; bad data is hard to unwind"),
        dict(consumer_id="rpt-finance-close", consumer_name="Finance Month-End Close",
             kind="report", source_tables=["warehouse.exp_orders_finance_extract",
                                           "warehouse.fct_settlements"],
             owner_team="payments-eng", criticality="tier_1",
             weekly_viewers=12, is_external=False,
             notes="Regulatory deadline; late data has audit consequences"),
        dict(consumer_id="api-partner-settlement", consumer_name="Partner Settlement API",
             kind="api", source_tables=["warehouse.fct_settlements",
                                        "warehouse.exp_payments_treasury_feed"],
             owner_team="payments-eng", criticality="tier_1",
             weekly_viewers=0, is_external=True,
             notes="Partners poll this hourly; SLA in contract"),
        dict(consumer_id="dash-growth-roas", consumer_name="Growth ROAS",
             kind="dashboard", source_tables=["warehouse.fct_ad_spend",
                                              "warehouse.fct_attribution"],
             owner_team="growth-analytics", criticality="tier_3",
             weekly_viewers=22, is_external=False, notes=None),
        dict(consumer_id="retl-ads-sync", consumer_name="Ad Platform Audience Sync",
             kind="reverse_etl", source_tables=["warehouse.dim_segments",
                                                "warehouse.exp_marketing_ads_sync"],
             owner_team="growth-analytics", criticality="tier_3",
             weekly_viewers=0, is_external=True, notes="Spends money on bad data"),
        dict(consumer_id="dash-support", consumer_name="Support Queue Health",
             kind="dashboard", source_tables=["warehouse.fct_support"],
             owner_team="crm-data", criticality="tier_3",
             weekly_viewers=140, is_external=False, notes=None),
    ]


# ---------------------------------------------------------------------
#  Column lineage for the spine
# ---------------------------------------------------------------------

def build_column_lineage() -> list[tuple]:
    """Column-level edges along the revenue spine.

    Only the spine is covered, which is realistic -- most companies have
    partial lineage. It is enough for the agent to answer "does a change
    to raw_orders.amount actually reach the CFO dashboard?"
    """
    return [
        ("warehouse.raw_orders", "amount", "warehouse.stg_orders_orders",
         "amount_usd", "cast"),
        ("warehouse.stg_orders_orders", "amount_usd", "warehouse.fct_orders",
         "amount_usd", "passthrough"),
        ("warehouse.fct_orders", "amount_usd", "warehouse.fct_daily_revenue",
         "gross_usd", "aggregate"),
        ("warehouse.raw_orders", "order_id", "warehouse.fct_orders",
         "order_id", "passthrough"),
        ("warehouse.raw_orders", "customer_id", "warehouse.fct_orders",
         "customer_id", "passthrough"),
        ("warehouse.raw_customers", "email", "warehouse.dim_customers",
         "email", "passthrough"),
        ("warehouse.raw_customers", "customer_id", "warehouse.dim_customers",
         "customer_id", "passthrough"),
        ("warehouse.dim_customers", "customer_id", "warehouse.fct_orders",
         "customer_id", "join_key"),
        ("warehouse.fct_orders", "amount_usd", "warehouse.fraud_features",
         "order_amount_z", "aggregate"),
        ("warehouse.fct_orders", "order_id", "warehouse.fraud_features",
         "order_id", "passthrough"),
    ]
