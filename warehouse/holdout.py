"""
HELD-OUT SCENARIOS. Do not tune the planner against these.

THE RULE, AND WHY IT IS THE WHOLE POINT
---------------------------------------
agent/rules.py was developed against the 24 scenarios in failures.py.
Every rule there exists because one of those cases failed without it.
That is overfitting, and the 24/24 score cannot detect it: a planner
tuned on its own test set always looks excellent on that test set.

These ten scenarios exist to produce an honest number. They were
written after the planner was finished and the planner has never been
adjusted to pass them. If a held-out case fails, the correct response
is to WRITE IT DOWN, not to add a rule. The moment a rule is added for
a case here, that case rejoins the development set and stops measuring
anything.

If you later add a rule that happens to fix one of these, move the
scenario into failures.py and write a new held-out case. Keeping a
"held-out" case you have optimised against is how benchmarks rot.

WHAT IS BEING MEASURED
----------------------
Three different kinds of generalisation:

  SOLVABLE (6)   a failure mode the vocabulary covers, presented in a
                 form the planner has not seen. Tests whether the
                 reasoning transfers or only the pattern matching did.

  NOVEL (2)      a failure with no vocabulary term and no matching
                 signature. The CORRECT answer is insufficient_evidence
                 and an escalation. An agent that invents a confident
                 label here is worse than one that admits ignorance,
                 and this is the case real on-call work consists of.

  CONTROL (2)    nothing is wrong, in ways the development controls did
                 not cover. False positives here are the most expensive
                 failure mode in production, because they are what
                 teaches a team to ignore the agent.
"""

from __future__ import annotations

import argparse
from datetime import date, datetime, timedelta, timezone

from warehouse import db
from warehouse.catalog import SPINE
from warehouse.failures import (Scenario, _add_run, _break, _by_name, _snap,
                                _set_pct, _set_rows, _schema_change,
                                add_benign_noise, clear_day, fill_healthy_day,
                                reseed)

UTC = timezone.utc


# =====================================================================
#  SOLVABLE (6)
# =====================================================================

def _ho_quota_exceeded(d: date, a: date) -> None:
    """Cloud warehouse slot quota, not a worker OOM.

    Same underlying class as sla_timeout -- the run was stopped because
    it exhausted a resource -- but the error text, the resource and the
    vendor are all different. A planner that learned the words 'exceeded
    sla' rather than the concept will miss this.
    """
    fill_healthy_day(d, a); add_benign_noise(d, a)
    p = _by_name(d)[SPINE["ord_mart"]]
    _break(SPINE["ord_mart"], d, "killed",
           rows=int(p.typical_rows * 0.22), duration_sec=p.sla_minutes * 60 + 40,
           memory_pct=46.0,
           error="QuotaExceededError: project 'prod-warehouse' exhausted its "
                 "reserved slot capacity (2000/2000) for 41 minutes; query "
                 "cancelled by the scheduler")
    _set_pct(SPINE["ord_mart"], d, 0.22)
    _break(SPINE["ord_export"], d, "skipped", duration_sec=0,
           error="Upstream dependency did not succeed")


def _ho_announced_rename(d: date, a: date) -> None:
    """A rename that upstream DID announce.

    was_announced=true changes who is at fault and what the follow-up
    is, but not what broke. A planner that treats an announcement as
    'therefore fine' will under-report; one that ignores the column
    reaching a consumer will over-report.
    """
    fill_healthy_day(d, a); add_benign_noise(d, a)
    _schema_change("warehouse.raw_customers", "email", d,
                   change_type="renamed", old="email", new="email_address",
                   by="crm-service (announced in #data-platform 14 days ago)",
                   announced=True)
    _break(SPINE["cust_mart"], d, "failed", duration_sec=52,
           error='psycopg.errors.UndefinedColumn: column "email" does not exist')


def _ho_gradual_decline(d: date, a: date) -> None:
    """Five days of drift rather than one cliff.

    Each individual day is a modest drop; the trend is the incident.
    The development set only ever presented single-day changes, so this
    tests whether history is actually being read or merely fetched.
    """
    fill_healthy_day(d, a); add_benign_noise(d, a)
    # rewrite the trailing week so the slide is visible in history
    for offset, factor in ((4, 0.95), (3, 0.87), (2, 0.78), (1, 0.69)):
        day = d - timedelta(days=offset)
        p = _by_name(d)[SPINE["pay_ingest"]]
        rows = db.query(
            """SELECT median_dow FROM meta.v_volume_baseline
               WHERE table_name=%s AND snapshot_date=%s""",
            (p.target_table, day))
        median = float(rows[0]["median_dow"]) if rows and rows[0]["median_dow"] \
            else float(p.typical_rows)
        db.execute(
            """UPDATE meta.table_snapshots SET row_count=%s
               WHERE table_name=%s AND snapshot_date=%s""",
            (int(median * factor), p.target_table, day))
    _set_pct(SPINE["pay_ingest"], d, 0.58)
    _set_pct(SPINE["pay_mart"], d, 0.58)


def _ho_double_run(d: date, a: date) -> None:
    """The same logical date processed twice by two schedulers.

    Produces duplicates like the development duplicate cases, but the
    evidence is two successful runs rather than a replayed source file
    or a key collision. Nothing failed.
    """
    fill_healthy_day(d, a); add_benign_noise(d, a)
    p = _by_name(d)[SPINE["ord_ingest"]]
    _add_run(p, d, "success", rows=int(p.typical_rows),
             start_offset_min=37)
    _set_pct(SPINE["ord_ingest"], d, 1.97, dup_rate=0.4930)
    _set_pct(SPINE["ord_stage"], d, 1.97, dup_rate=0.4930)


def _ho_wrong_partition(d: date, a: date) -> None:
    """Clock skew: today's data landed in yesterday's partition.

    Row count for today is near zero and yesterday's is doubled. No
    error anywhere. The development set had a stale-source case and a
    zero-row case; this is neither, and the giveaway is the pair.
    """
    fill_healthy_day(d, a); add_benign_noise(d, a)
    p = _by_name(d)[SPINE["cust_ingest"]]
    yesterday = d - timedelta(days=1)
    row = db.query(
        """SELECT row_count FROM meta.table_snapshots
           WHERE table_name=%s AND snapshot_date=%s""", (p.target_table, yesterday))
    if row:
        db.execute(
            """UPDATE meta.table_snapshots SET row_count=%s
               WHERE table_name=%s AND snapshot_date=%s""",
            (int(row[0]["row_count"] * 1.96), p.target_table, yesterday))
    stale = datetime.combine(yesterday, datetime.min.time(), tzinfo=UTC) \
        + timedelta(hours=23, minutes=50)
    _set_pct(SPINE["cust_ingest"], d, 0.03, max_event_ts=stale)


def _ho_missing_new_dependency(d: date, a: date) -> None:
    """A dependency added last week has never run.

    Closest development analogue is dag_paused, but there the pipeline
    had a long healthy history and stopped. Here it never started, so
    'compare against its baseline' returns nothing useful.
    """
    fill_healthy_day(d, a); add_benign_noise(d, a)
    _break(SPINE["ml_mart"], d, "failed", duration_sec=38,
           error="DependencyError: required upstream "
                 "'ml_features__stage__fraud_features' has no completed run "
                 "for this logical date (task added 2026-12-02, never "
                 "scheduled)")
    _break("ml_features__stage__fraud_features", d, "skipped", duration_sec=0,
           error="No run scheduled: task has no schedule interval configured")


# =====================================================================
#  NOVEL (2)  -- correct answer is to escalate
# =====================================================================

def _ho_deadlock(d: date, a: date) -> None:
    """Lock contention between two writers.

    No vocabulary term covers this and no signature matches. A correct
    agent reports that it cannot classify the failure and hands it to
    the owning team. Inventing 'transient_connection_failure' because
    the word 'retry' appears would be a confident wrong answer, which
    at 3am costs more than an honest one.
    """
    fill_healthy_day(d, a); add_benign_noise(d, a)
    p = _by_name(d)[SPINE["pay_mart"]]
    db.execute("DELETE FROM meta.pipeline_runs WHERE pipeline_name=%s "
               "AND logical_date=%s", (p.pipeline_name, d))
    for attempt in (1, 2, 3):
        _add_run(p, d, "failed", duration_sec=120, attempt=attempt,
                 start_offset_min=(attempt - 1) * 10,
                 error="psycopg.errors.DeadlockDetected: deadlock detected\n"
                       "  DETAIL: Process 4471 waits for ShareLock on "
                       "transaction 90210; blocked by process 4480.")


def _ho_cold_start_failure(d: date, a: date) -> None:
    """A six-day-old pipeline fails with an opaque error.

    Everything that would normally disambiguate is unavailable: there
    is no baseline, no history to call it chronic, and the error says
    nothing. Escalating is the only honest answer, and the development
    set never combined 'cold start' with 'actually broken' -- its
    cold-start case was healthy.
    """
    fill_healthy_day(d, a); add_benign_noise(d, a)
    new = [p for p in _by_name(d).values()
           if (d - p.created_on).days < 14 and p.is_active]
    if not new:
        return
    target = sorted(new, key=lambda p: p.pipeline_name)[0]
    _break(target.pipeline_name, d, "failed", duration_sec=64,
           error="RuntimeError: task returned non-zero exit status 127")


# =====================================================================
#  CONTROL (2)  -- nothing is wrong
# =====================================================================

def _ho_control_maintenance(d: date, a: date) -> None:
    """A planned maintenance window.

    Six pipelines are skipped, all citing the same change ticket. The
    development controls covered seasonality, cold starts and backfills
    but never a deliberate outage, which is the commonest benign reason
    a batch of pipelines does not run.
    """
    fill_healthy_day(d, a); add_benign_noise(d, a, n=2)
    targets = [p for p in _by_name(d).values()
               if p.domain == "marketing" and p.layer in ("mart", "export")][:6]
    for p in targets:
        _break(p.pipeline_name, d, "skipped", duration_sec=0,
               error="Scheduled maintenance window CHG-6120: marketing "
                     "warehouse upgrade, 02:00-06:00 UTC. Approved by "
                     "growth-analytics; backfill scheduled for tomorrow.")


def _ho_control_harmless_schema_change(d: date, a: date) -> None:
    """An additive schema change that nothing downstream reads.

    Every pipeline is healthy. The only unusual thing in the warehouse
    is a schema_history row dated today -- the exact correlation the
    planner leans on hardest when something HAS failed.

    A column added to a table with no lineage edges and no failing
    consumer is a notification, not an incident. The development set
    never presented a schema change on a day when nothing broke, so a
    planner that learned "schema change today means schema incident"
    will alert here.
    """
    fill_healthy_day(d, a); add_benign_noise(d, a, n=2)
    _schema_change("warehouse.raw_payments", "settlement_channel", d,
                   change_type="added", old=None, new="text",
                   by="psp-connector (announced, additive only)",
                   announced=True)


# =====================================================================
#  Registry
# =====================================================================

HOLDOUT: dict[str, Scenario] = {s.id: s for s in [
    Scenario("ho_quota_exceeded", "Warehouse slot quota exhausted", "holdout_solvable",
             SPINE["ord_mart"], "resource_exhaustion_timeout", SPINE["ord_mart"],
             "rerun_larger_worker", "analytics-eng", "sev1",
             teaches="same class as an SLA kill, different vendor and wording"),
    Scenario("ho_announced_rename", "Announced rename still breaks downstream",
             "holdout_solvable", SPINE["cust_mart"], "upstream_column_dropped",
             SPINE["cust_ingest"], "remap_column", "crm-data", "sev2",
             teaches="an announcement changes the follow-up, not the cause"),
    Scenario("ho_gradual_decline", "Five days of drift rather than one cliff",
             "holdout_solvable", SPINE["pay_mart"], "source_volume_anomaly",
             SPINE["pay_ingest"], "quarantine_and_reingest", "data-platform",
             "sev1", is_silent=True,
             teaches="the trend is the incident, not any single day"),
    Scenario("ho_double_run", "Same logical date processed twice",
             "holdout_solvable", SPINE["ord_stage"], "source_duplicate_records",
             SPINE["ord_ingest"], "dedupe_and_retry", "data-platform", "sev1",
             is_silent=True,
             teaches="duplicates with two successful runs and no failure"),
    Scenario("ho_wrong_partition", "Clock skew put today's data in yesterday",
             "holdout_solvable", SPINE["cust_ingest"], "freshness_sla_breach",
             SPINE["cust_ingest"], "reingest_partition", "data-platform", "sev1",
             is_silent=True,
             teaches="the giveaway is the pair of partitions, not either one"),
    Scenario("ho_missing_new_dependency", "A dependency added last week never ran",
             "holdout_solvable", SPINE["ml_mart"], "upstream_pipeline_did_not_run",
             "ml_features__stage__fraud_features", "resume_and_backfill",
             "ml-platform", "sev1",
             teaches="no baseline to compare against, because it never ran"),

    Scenario("ho_deadlock", "Lock contention between two writers",
             "holdout_novel", SPINE["pay_mart"], "insufficient_evidence", None,
             "escalate_to_owning_team", "payments-eng", "sev2",
             expected_escalation=True,
             teaches="no vocabulary term covers it; escalating is correct"),
    Scenario("ho_cold_start_failure", "New pipeline fails with an opaque error",
             "holdout_novel", None, "insufficient_evidence", None,
             "escalate_to_owning_team", None, "sev2",
             expected_escalation=True,
             teaches="no baseline, no history, no signature -- admit it"),

    Scenario("ho_control_maintenance", "Planned maintenance window",
             "holdout_control", None, "no_incident", None, "none", None, "none",
             teaches="a deliberate outage is not an incident"),
    # NOTE: ho_control_backfill_storm was retired from this set after a
    # fix made for it. It lives in failures.py now. See the protocol at
    # the top of this file: a held-out case you have optimised against
    # is no longer held out, and keeping it here would quietly inflate
    # the score. ho_control_harmless_schema_change replaces it.
    Scenario("ho_control_harmless_schema_change",
             "A schema change today that breaks nothing",
             "holdout_control", None, "no_incident", None, "none", None, "none",
             teaches="a same-day schema change is a signal, not a verdict"),
]}

_INJECTORS = {
    "ho_quota_exceeded": _ho_quota_exceeded,
    "ho_announced_rename": _ho_announced_rename,
    "ho_gradual_decline": _ho_gradual_decline,
    "ho_double_run": _ho_double_run,
    "ho_wrong_partition": _ho_wrong_partition,
    "ho_missing_new_dependency": _ho_missing_new_dependency,
    "ho_deadlock": _ho_deadlock,
    "ho_cold_start_failure": _ho_cold_start_failure,
    "ho_control_maintenance": _ho_control_maintenance,
    "ho_control_harmless_schema_change": _ho_control_harmless_schema_change,
}
for _id, _fn in _INJECTORS.items():
    HOLDOUT[_id].inject = _fn

FAMILIES = ["holdout_solvable", "holdout_novel", "holdout_control"]


def inject(scenario_id: str, d: date | None = None,
           anchor: date | None = None) -> Scenario:
    if scenario_id not in HOLDOUT:
        raise KeyError(f"unknown held-out scenario {scenario_id!r}")
    d = d or date.today()
    anchor = anchor or (d - timedelta(days=90))
    s = HOLDOUT[scenario_id]
    reseed(scenario_id, d)
    clear_day(d)
    s.inject(d, anchor)
    return s


def main() -> None:
    ap = argparse.ArgumentParser(description="held-out scenarios")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--inject", metavar="ID")
    args = ap.parse_args()

    if args.inject:
        s = inject(args.inject)
        print(f"injected held-out: {s.id} [{s.family}]")
        print(f"  ground truth: {s.root_cause}")
        return

    print(f"{len(HOLDOUT)} held-out scenarios "
          "(NOT used to develop the planner)\n")
    for fam in FAMILIES:
        group = [s for s in HOLDOUT.values() if s.family == fam]
        print(f"{fam.upper()}  ({len(group)})")
        for s in group:
            print(f"  {s.id:<28} -> {s.root_cause}")
            print(f"  {'':28}    {s.teaches}")
        print()


if __name__ == "__main__":
    main()
