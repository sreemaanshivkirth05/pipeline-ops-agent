"""
Seed the platform: teams, consumers, lineage, 120 pipelines, 90 days of runs.

    python -m warehouse.seed

WHAT 90 DAYS BUYS YOU
---------------------
The baseline in meta.v_volume_baseline compares each day against the
same weekday over the previous 8 weeks. That needs 56 days of history
before it produces a usable number, so 90 days gives every mature
pipeline a real baseline with room to spare -- and it reaches back far
enough to include Black Friday, which is the day that punishes any
agent using a mean instead of a median.

WHAT IS DELIBERATELY IMPERFECT
------------------------------
A spotless history teaches the agent that every deviation is an
incident, and it will then page a human about rounding error. So the
seed includes, on purpose:

  * ~3% of runs retry once and then succeed  (transient, not an incident)
  * +-6% daily volume noise                  (normal variation)
  * 9 cold-start pipelines with <14 days      (no trustworthy baseline)
  * 4 deactivated pipelines with no runs      (absence is not failure)
  * one Black Friday at ~3x volume            (median, not mean)
  * weekends ~40% below weekdays              (seasonality, not an incident)

Every one of those is a chance for the agent to be wrong in a way a
real on-call engineer would never be. That is what the evals measure.
"""

from __future__ import annotations

import random
from datetime import date, datetime, timedelta, timezone

from warehouse import catalog, db, seasonality

UTC = timezone.utc
RNG = random.Random(20270101)        # deterministic -> reproducible evals

DAYS_OF_HISTORY = 90
BUSINESS_DATA_DAYS = 7               # physical rows; metadata covers all 90
RETRY_RATE = 0.03


# ---------------------------------------------------------------------
#  Reference data
# ---------------------------------------------------------------------

def load_teams() -> None:
    db.executemany(
        """INSERT INTO meta.teams
           (team_name, slack_channel, escalation_email, timezone, page_after_hours)
           VALUES (%s,%s,%s,%s,%s)
           ON CONFLICT (team_name) DO NOTHING""",
        [(t["team_name"], t["slack_channel"], t["escalation_email"],
          t["timezone"], t["page_after_hours"]) for t in catalog.TEAMS],
    )
    print(f"  teams: {len(catalog.TEAMS)}")


def load_on_call(today: date) -> None:
    """Weekly rotations covering the whole history plus two weeks ahead.

    Rotations are historical as well as current because an incident
    report for last Tuesday should name whoever was on call last
    Tuesday, not whoever is on call now.
    """
    rows = []
    start = today - timedelta(days=DAYS_OF_HISTORY + 7)
    # align to Monday so rotations change on a predictable day
    start -= timedelta(days=start.isoweekday() - 1)

    week = 0
    cursor = start
    while cursor <= today + timedelta(days=14):
        for team, engineers in catalog.ON_CALL_ENGINEERS.items():
            rows.append((team, engineers[week % len(engineers)],
                         cursor, cursor + timedelta(days=6)))
        cursor += timedelta(days=7)
        week += 1

    db.executemany(
        """INSERT INTO meta.on_call (team_name, engineer, starts_on, ends_on)
           VALUES (%s,%s,%s,%s)
           ON CONFLICT (team_name, starts_on) DO NOTHING""",
        rows,
    )
    print(f"  on-call rotations: {len(rows)}")


def load_approvers() -> None:
    """Who may approve what.

    max_risk is the interesting column: most on-call engineers can
    approve a retry but not a destructive backfill. The agent has to
    route a high-risk action to someone who can actually sign it off,
    and 'nobody available can approve this' is a legitimate outcome
    that should escalate rather than stall silently.
    """
    rows = []
    for team, engineers in catalog.ON_CALL_ENGINEERS.items():
        for i, eng in enumerate(engineers):
            username = eng.lower().replace(" ", ".")
            # first engineer per team is the lead and can approve anything
            max_risk = "high" if i == 0 else ("medium" if i == 1 else "low")
            rows.append((username, eng, team, max_risk, True))

    db.executemany(
        """INSERT INTO ops.approvers
           (username, display_name, team_name, max_risk, is_active)
           VALUES (%s,%s,%s,%s,%s)
           ON CONFLICT (username) DO NOTHING""",
        rows,
    )
    print(f"  approvers: {len(rows)}")


def load_seasonal_events(today: date) -> None:
    """The promotional calendar the agent consults before calling a spike.

    Includes the Black Friday window already baked into the volume model
    plus a planned sale covering today. That last one is not a cheat: a
    campaign calendar naturally covers the current date, and without an
    entry for today the control scenario that injects a seasonal spike
    would be unanswerable.
    """
    bf = seasonality.black_friday(today.year)
    rows = [
        ("Black Friday", bf, bf, 3.15, [], "marketing-calendar",
         "Single-day peak; volume model reflects it"),
        ("Cyber Monday", bf + timedelta(days=3), bf + timedelta(days=3),
         2.27, [], "marketing-calendar", None),
        ("Post-BF week", bf + timedelta(days=1), bf + timedelta(days=6),
         1.45, [], "marketing-calendar", "Elevated through the weekend"),
        # A window, not a single day. Anchoring this to the seed date
        # meant the calendar silently stopped covering "today" as soon
        # as the clock rolled past midnight, and a control scenario that
        # depended on it began failing for a reason that had nothing to
        # do with the agent.
        ("Winter Flash Sale", today - timedelta(days=3), today + timedelta(days=3),
         3.00, [], "marketing-calendar",
         "Promotion announced 3 weeks ahead; expect ~3x order volume"),
    ]
    db.executemany(
        """INSERT INTO meta.seasonal_events
           (event_name, starts_on, ends_on, expected_multiplier,
            affects_domains, source, notes)
           VALUES (%s,%s,%s,%s,%s,%s,%s)""",
        rows,
    )
    print(f"  seasonal events: {len(rows)}")


def load_consumers() -> None:
    consumers = catalog.build_consumers()
    db.executemany(
        """INSERT INTO meta.data_consumers
           (consumer_id, consumer_name, kind, source_tables, owner_team,
            criticality, weekly_viewers, is_external, notes)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
           ON CONFLICT (consumer_id) DO NOTHING""",
        [(c["consumer_id"], c["consumer_name"], c["kind"], c["source_tables"],
          c["owner_team"], c["criticality"], c["weekly_viewers"],
          c["is_external"], c["notes"]) for c in consumers],
    )
    print(f"  downstream consumers: {len(consumers)}")


def load_column_lineage() -> None:
    rows = catalog.build_column_lineage()
    db.executemany(
        """INSERT INTO meta.column_lineage
           (source_table, source_column, target_table, target_column, transform)
           VALUES (%s,%s,%s,%s,%s)
           ON CONFLICT DO NOTHING""",
        rows,
    )
    print(f"  column lineage edges: {len(rows)}")


def load_pipelines(today: date) -> list[catalog.Pipeline]:
    pipelines = catalog.build_estate(today)
    db.executemany(
        """INSERT INTO meta.pipeline_definitions
           (pipeline_name, domain, layer, target_table, schedule_cron,
            sla_tier, sla_minutes, freshness_sla_hours, owner_team,
            upstream_pipelines, source_tables, typical_rows,
            typical_duration_sec, created_on, is_active)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
           ON CONFLICT (pipeline_name) DO NOTHING""",
        [p.as_row() for p in pipelines],
    )
    by_layer: dict[str, int] = {}
    for p in pipelines:
        by_layer[p.layer] = by_layer.get(p.layer, 0) + 1
    inactive = sum(1 for p in pipelines if not p.is_active)
    cold = sum(1 for p in pipelines if (today - p.created_on).days < 30)
    print(f"  pipelines: {len(pipelines)}  "
          f"({', '.join(f'{k}={v}' for k, v in sorted(by_layer.items()))})")
    print(f"    tier_1={sum(1 for p in pipelines if p.sla_tier == 'tier_1')}, "
          f"cold-start={cold}, inactive={inactive}")
    return pipelines


# ---------------------------------------------------------------------
#  Business rows (small, last 7 days only)
# ---------------------------------------------------------------------

COUNTRIES = ["US", "GB", "DE", "IN", "BR", "CA", "AU", "FR"]
STATUSES = ["completed"] * 86 + ["refunded"] * 8 + ["cancelled"] * 6
METHODS = ["card", "card", "card", "bank_transfer", "wallet"]


def seed_business_data(today: date, anchor: date) -> None:
    """Physical rows for the trailing week.

    Only 7 days, because the agent diagnoses from metadata. These rows
    exist so a tool that actually queries fct_orders returns something
    real -- useful for the agent's own verification step after a fix.
    """
    cust, orders, pays, dim, fct, rev = [], [], [], [], [], []
    customer_id, order_id, payment_id = 100_000, 500_000, 900_000

    for offset in range(BUSINESS_DATA_DAYS - 1, -1, -1):
        d = today - timedelta(days=offset)
        base = datetime.combine(d, datetime.min.time(), tzinfo=UTC)
        factor = seasonality.seasonal_factor(d, anchor=anchor)

        n_cust = max(1, int(350 * factor * RNG.uniform(0.94, 1.06)))
        for _ in range(n_cust):
            customer_id += 1
            ts = base + timedelta(seconds=RNG.randint(0, 86399))
            email = f"user{customer_id}@example.com"
            country = RNG.choice(COUNTRIES)
            cust.append((customer_id, email, country, ts, f"crm_{d}.csv"))
            dim.append((customer_id, email, country, d))

        n_ord = max(1, int(4000 * factor * RNG.uniform(0.94, 1.06)))
        gross = 0.0
        for _ in range(n_ord):
            order_id += 1
            ts = base + timedelta(seconds=RNG.randint(0, 86399))
            amount = round(RNG.lognormvariate(3.6, 0.7), 2)
            status = RNG.choice(STATUSES)
            cid = RNG.randint(100_001, customer_id)
            orders.append((order_id, cid, ts, f"{amount:.2f}", "USD",
                           status, f"orders_{d}.json"))
            fct.append((order_id, cid, d, amount, status))
            gross += amount
            if RNG.random() < 0.92:
                payment_id += 1
                pays.append((payment_id, order_id,
                             ts + timedelta(seconds=RNG.randint(1, 600)),
                             f"{amount:.2f}", RNG.choice(METHODS), f"psp_{d}.csv"))

        rev.append((d, n_ord, round(gross, 2)))

    db.executemany("""INSERT INTO warehouse.raw_customers
        (customer_id,email,country,signup_ts,_source_file)
        VALUES (%s,%s,%s,%s,%s)""", cust)
    db.executemany("""INSERT INTO warehouse.raw_orders
        (order_id,customer_id,order_ts,amount,currency,status,_source_file)
        VALUES (%s,%s,%s,%s,%s,%s,%s)""", orders)
    db.executemany("""INSERT INTO warehouse.raw_payments
        (payment_id,order_id,paid_ts,amount,method,_source_file)
        VALUES (%s,%s,%s,%s,%s,%s)""", pays)
    db.executemany("""INSERT INTO warehouse.dim_customers
        (customer_id,email,country,signup_date) VALUES (%s,%s,%s,%s)
        ON CONFLICT (customer_id) DO NOTHING""", dim)
    db.executemany("""INSERT INTO warehouse.fct_orders
        (order_id,customer_id,order_date,amount_usd,status)
        VALUES (%s,%s,%s,%s,%s) ON CONFLICT (order_id) DO NOTHING""", fct)
    db.executemany("""INSERT INTO warehouse.fct_daily_revenue
        (revenue_date,order_count,gross_usd) VALUES (%s,%s,%s)
        ON CONFLICT (revenue_date) DO NOTHING""", rev)

    print(f"  business rows: {len(cust):,} customers, {len(orders):,} orders, "
          f"{len(pays):,} payments ({BUSINESS_DATA_DAYS}d)")


# ---------------------------------------------------------------------
#  Run history + fingerprints
# ---------------------------------------------------------------------

def _cron_start(pipeline: catalog.Pipeline, d: date) -> datetime:
    minute, hour = pipeline.schedule_cron.split()[0:2]
    return datetime.combine(d, datetime.min.time(), tzinfo=UTC) + timedelta(
        hours=int(hour), minutes=int(minute)
    )


def seed_runs_and_snapshots(pipelines: list[catalog.Pipeline],
                            today: date, anchor: date) -> None:
    """90 days of healthy history for every active, already-created pipeline.

    Three rules govern whether a (pipeline, day) pair gets a run:

      * created_on  -- a pipeline that did not exist produces no runs.
                       This is what creates the cold-start cases.
      * is_active   -- a deactivated pipeline stops producing runs.
                       Absence of a run is NOT a failure, and an agent
                       that cannot tell the difference reports four
                       phantom incidents every single day.
      * today       -- today is left EMPTY. Scenarios fill it in, so the
                       history is a clean baseline and nothing leaks
                       between eval cases.
    """
    run_rows, snap_rows = [], []

    for p in pipelines:
        for offset in range(DAYS_OF_HISTORY, 0, -1):     # excludes today
            d = today - timedelta(days=offset)

            if d < p.created_on or not p.is_active:
                continue

            start = _cron_start(p, d)

            # transient retry that then succeeds
            attempts = 2 if RNG.random() < RETRY_RATE else 1
            if attempts == 2:
                run_rows.append((
                    p.pipeline_name, d, "failed", start,
                    start + timedelta(seconds=25), 25, None, 1,
                    "ConnectionResetError: upstream connection reset by peer",
                    RNG.uniform(30, 55), "scheduler",
                ))
                start += timedelta(minutes=4)

            rows = seasonality.daily_rows(p.typical_rows, d,
                                          anchor=anchor, rng=RNG)
            if p.layer == "export" and p.typical_rows == 1:
                rows = 1

            # duration tracks volume: a 3x day really does take longer.
            # Without this, Black Friday looks like a volume spike with
            # no runtime change, which is physically implausible and
            # removes a legitimate diagnostic signal.
            vol_ratio = rows / max(1, p.typical_rows)
            dur = int(p.typical_duration_sec
                      * (0.55 + 0.45 * vol_ratio)
                      * RNG.uniform(0.85, 1.18))
            dur = max(10, dur)

            run_rows.append((
                p.pipeline_name, d, "success", start,
                start + timedelta(seconds=dur), dur, rows, attempts, None,
                RNG.uniform(25, 72), "scheduler",
            ))

            snap_rows.append((
                p.target_table, d, rows, None, rows,
                round(RNG.uniform(0.0, 0.004), 4),      # healthy null rate
                round(RNG.uniform(0.0, 0.002), 4),      # healthy dup rate
                start + timedelta(seconds=dur),
            ))

    db.executemany(
        """INSERT INTO meta.pipeline_runs
           (pipeline_name, logical_date, status, started_at, ended_at,
            duration_sec, rows_written, attempt, error_message,
            worker_memory_pct, triggered_by)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        run_rows,
    )
    # Several pipelines can share a target table in a real catalog, so
    # collapse duplicates rather than letting the UNIQUE constraint fail.
    db.executemany(
        """INSERT INTO meta.table_snapshots
           (table_name, snapshot_date, row_count, total_row_count,
            distinct_keys, null_rate, duplicate_rate, max_event_ts)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
           ON CONFLICT (table_name, snapshot_date) DO UPDATE
             SET row_count = EXCLUDED.row_count,
                 max_event_ts = EXCLUDED.max_event_ts""",
        snap_rows,
    )
    print(f"  runs: {len(run_rows):,}   snapshots: {len(snap_rows):,} "
          f"({DAYS_OF_HISTORY}d, today left empty)")


# ---------------------------------------------------------------------

def main() -> None:
    today = date.today()
    anchor = today - timedelta(days=DAYS_OF_HISTORY)
    bf = seasonality.black_friday(today.year)

    print(f"Seeding platform  (today={today}, history={DAYS_OF_HISTORY}d)")
    load_teams()
    load_on_call(today)
    load_approvers()
    load_seasonal_events(today)
    load_consumers()
    load_column_lineage()
    pipelines = load_pipelines(today)
    seed_business_data(today, anchor)
    seed_runs_and_snapshots(pipelines, today, anchor)

    in_window = anchor <= bf <= today
    print(f"\n  Black Friday {bf} {'IS' if in_window else 'is NOT'} in the "
          f"history window")
    print("\nHealthy baseline ready. Today is empty -- no incident yet.")
    print("Next:  python -m warehouse.failures --list")


if __name__ == "__main__":
    main()
