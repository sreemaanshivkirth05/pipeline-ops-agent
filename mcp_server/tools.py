"""
The tools themselves: plain functions, no MCP in sight.

Keeping the implementations free of transport code means they can be
unit-tested directly and reused by the eval harness without standing up
a server. server.py is a thin adapter that registers these.

TOOL DESIGN RULES USED THROUGHOUT
---------------------------------
* Return a verdict, not just rows. `pct_of_dow_median = 0.11` makes the
  model do arithmetic and it will sometimes get it wrong; `status:
  "severe_drop"` alongside the number does not. Tools that pre-compute
  the judgement are more reliable than tools that dump data.

* Say when you cannot answer. A pipeline created six days ago has no
  trustworthy baseline. Returning `baseline_available: false` is the
  difference between an agent that says "no baseline yet" and one that
  reports a phantom incident.

* Never inline untrusted text. Error messages come back wrapped by
  security.untrusted() so the model can see which bytes came from
  outside.

* Bound everything. Every lookback and every result set has a ceiling.
"""

from __future__ import annotations

import json
import os
import socket
import time
import uuid
from datetime import date, timedelta
from typing import Any

from mcp_server import security as sec
from mcp_server.security import EXECUTE, PROPOSE, READ, ApprovalRequired, SecurityError
from warehouse import db

# Volume bands, per SLA tier.
#
# A single band for everything is wrong in both directions. At 0.60 a
# tier_1 revenue table can quietly lose a fifth of its rows and nobody
# notices; at 0.80 a tier_3 marketing table pages someone every time a
# campaign ends. Sensitivity should follow what the data is worth, so
# the band tightens as the tier rises.
TIER_BANDS: dict[str, tuple[float, float]] = {
    "tier_1": (0.80, 1.30),
    "tier_2": (0.70, 1.60),
    "tier_3": (0.55, 2.00),
}
DEFAULT_BAND = (0.60, 1.80)
SEVERE_LOW, SEVERE_HIGH = 0.25, 3.00

# How much each kind of signal contributes to a candidate's rank.
# `upstream_blocked` is deliberately tiny: a skipped pipeline is a
# derivative symptom, and a cascade produces several of them. They are
# worth SHOWING, because they reveal the shape of the blast radius, but
# never worth ranking above the thing that actually broke.
SIGNAL_WEIGHT = {
    "run_failed": 1.0,
    "no_run_recorded": 1.0,
    "volume_anomaly": 0.9,
    "stale_data": 0.8,
    "data_quality": 0.7,
    "upstream_blocked": 0.15,
}

# A same-weekday median built from fewer than this many samples is not
# trustworthy. 3 samples = 3 weeks of that weekday.
MIN_BASELINE_SAMPLES = 3

NULL_RATE_ALERT = 0.05
DUP_RATE_ALERT = 0.05

TIER_WEIGHT = {"tier_1": 9, "tier_2": 3, "tier_3": 1}

TOOL_TIERS: dict[str, str] = {}


def tool(tier: str):
    """Register a function's permission tier."""
    def deco(fn):
        TOOL_TIERS[fn.__name__] = tier
        fn.tier = tier
        return fn
    return deco


# =====================================================================
#  READ :: triage
# =====================================================================

@tool(READ)
def get_platform_health(logical_date: str | None = None) -> dict:
    """Everything worth a second look on one day, ranked by impact.

    This is the entry point. With 120 pipelines the agent cannot read
    them all, so this tool does the sweep and returns candidates
    ordered by business impact rather than by name or timestamp.

    Ranking deliberately ignores how loud a failure is. A tier_3
    dashboard throwing a stack trace ranks below a tier_1 settlement
    feed that silently wrote 9% of its usual rows, because the second
    one breaks a contractual partner API and the first one annoys
    twenty people.
    """
    d = sec.valid_date(logical_date)
    candidates: dict[str, dict] = {}

    def note(pipeline: str, kind: str, detail: dict) -> None:
        c = candidates.setdefault(pipeline, {"pipeline_name": pipeline,
                                             "signals": []})
        c["signals"].append({"type": kind, **detail})

    # ---- hard failures, judged on the FINAL attempt ------------------
    # A transient retry that recovered is not an incident. v_latest_runs
    # resolves to the last attempt, so recovered retries vanish here --
    # which is correct, and is the single most common false positive in
    # naive implementations.
    for r in db.query(
        """SELECT pipeline_name, status, error_message, attempt, sla_tier,
                  owner_team, duration_sec, sla_minutes, rows_written
           FROM   meta.v_latest_runs
           WHERE  logical_date=%s AND status IN ('failed','killed')""", (d,)):
        note(r["pipeline_name"], "run_failed", {
            "status": r["status"],
            "attempts": r["attempt"],
            "error": sec.untrusted(r["error_message"],
                                   "pipeline_runs.error_message"),
        })

    # ---- pipelines that should have run and did not ------------------
    # Absence is invisible unless you look for it. Deactivated pipelines
    # are excluded: no run is correct for them.
    for r in db.query(
        """SELECT d.pipeline_name, d.sla_tier
           FROM   meta.pipeline_definitions d
           LEFT   JOIN meta.pipeline_runs r
                  ON r.pipeline_name=d.pipeline_name AND r.logical_date=%s
           WHERE  d.is_active AND d.created_on <= %s AND r.run_id IS NULL""",
            (d, d)):
        note(r["pipeline_name"], "no_run_recorded",
             {"detail": "active pipeline produced no run for this date"})

    # ---- pipelines blocked by an upstream failure --------------------
    # Derivative symptoms, shown for context and ranked near zero. They
    # map the blast radius without competing with the real cause.
    for r in db.query(
        """SELECT pipeline_name, error_message FROM meta.v_latest_runs
           WHERE logical_date=%s AND status='skipped'""", (d,)):
        note(r["pipeline_name"], "upstream_blocked", {
            "detail": "did not run because an upstream dependency failed",
            "error": sec.untrusted(r["error_message"],
                                   "pipeline_runs.error_message"),
        })

    # ---- volume anomalies on the SEASONAL baseline -------------------
    for r in db.query(
        """SELECT b.table_name, b.row_count, b.median_dow, b.sample_days,
                  b.pct_of_dow_median, b.pct_of_median, d.pipeline_name,
                  d.sla_tier
           FROM   meta.v_volume_baseline b
           JOIN   meta.pipeline_definitions d ON d.target_table=b.table_name
           WHERE  b.snapshot_date=%s AND d.is_active""", (d,)):
        if r["sample_days"] is None or r["sample_days"] < MIN_BASELINE_SAMPLES:
            continue                       # cold start: no verdict possible
        pct = r["pct_of_dow_median"]
        if pct is None:
            continue
        lo, hi = TIER_BANDS.get(r["sla_tier"], DEFAULT_BAND)
        if lo <= float(pct) <= hi:
            continue
        detail = {
            "table": r["table_name"],
            "row_count": r["row_count"],
            "expected_median_same_weekday": int(r["median_dow"]),
            "pct_of_expected": float(pct),
            "tier_band": [lo, hi],
            "verdict": _volume_verdict(float(pct), r["sla_tier"]),
        }
        # How the run was triggered usually explains an odd volume. A
        # manual backfill reprocessing history legitimately writes two
        # or three times the usual rows. Surfacing the trigger lets the
        # agent discount it; omitting it invites a false positive on
        # every planned backfill.
        trig = db.query(
            """SELECT triggered_by, attempt FROM meta.v_latest_runs
               WHERE pipeline_name=%s AND logical_date=%s""",
            (r["pipeline_name"], d))
        if trig:
            detail["triggered_by"] = trig[0]["triggered_by"]
            if trig[0]["triggered_by"] != "scheduler":
                detail["likely_benign"] = (
                    f"run was triggered by '{trig[0]['triggered_by']}', not the "
                    "scheduler, which commonly explains an unusual row count"
                )
        note(r["pipeline_name"], "volume_anomaly", detail)

    # ---- stale data despite a successful run -------------------------
    for r in db.query(
        """SELECT s.table_name, s.max_event_ts, d.pipeline_name,
                  d.freshness_sla_hours
           FROM   meta.table_snapshots s
           JOIN   meta.pipeline_definitions d ON d.target_table=s.table_name
           WHERE  s.snapshot_date=%s AND d.is_active
             AND  s.max_event_ts < (%s::date + interval '1 day'
                                    - (d.freshness_sla_hours || ' hours')::interval)
        """, (d, d)):
        note(r["pipeline_name"], "stale_data", {
            "table": r["table_name"],
            "newest_event": r["max_event_ts"].isoformat(),
            "freshness_sla_hours": r["freshness_sla_hours"],
        })

    # ---- quality: nulls and duplicates -------------------------------
    for r in db.query(
        """SELECT s.table_name, s.null_rate, s.duplicate_rate, d.pipeline_name
           FROM   meta.table_snapshots s
           JOIN   meta.pipeline_definitions d ON d.target_table=s.table_name
           WHERE  s.snapshot_date=%s AND d.is_active
             AND (s.null_rate > %s OR s.duplicate_rate > %s)""",
            (d, NULL_RATE_ALERT, DUP_RATE_ALERT)):
        detail = {"table": r["table_name"]}
        if r["null_rate"] and float(r["null_rate"]) > NULL_RATE_ALERT:
            detail["null_rate"] = float(r["null_rate"])
        if r["duplicate_rate"] and float(r["duplicate_rate"]) > DUP_RATE_ALERT:
            detail["duplicate_rate"] = float(r["duplicate_rate"])
        note(r["pipeline_name"], "data_quality", detail)

    # ---- rank --------------------------------------------------------
    meta_rows = {r["pipeline_name"]: r for r in db.query(
        """SELECT pipeline_name, sla_tier, owner_team, domain, layer
           FROM meta.pipeline_definitions""")}

    ranked = []
    for name, c in candidates.items():
        m = meta_rows.get(name, {})
        tier = m.get("sla_tier", "tier_3")
        impact = _impact_score(name)
        # Strongest signal decides the weight, rather than the sum: a
        # pipeline with four derivative symptoms is not four times more
        # broken than one that actually failed.
        weight = max((SIGNAL_WEIGHT.get(s["type"], 0.5) for s in c["signals"]),
                     default=0.5)
        score = TIER_WEIGHT.get(tier, 1) * (1 + impact) * weight
        ranked.append({
            **c,
            "sla_tier": tier,
            "owner_team": m.get("owner_team"),
            "domain": m.get("domain"),
            "layer": m.get("layer"),
            "downstream_impact_score": impact,
            "priority_score": round(score, 2),
        })
    # Tie-break by name. Postgres does not guarantee row order without
    # ORDER BY, so the dict insertion order above varies between
    # executions; with a plain score sort, two candidates on the same
    # score swapped places between runs and the agent investigated a
    # different pipeline each time. Reproducibility has to be explicit.
    ranked.sort(key=lambda x: (-x["priority_score"], x["pipeline_name"]))

    totals = {r["status"]: r["c"] for r in db.query(
        "SELECT status, count(*) c FROM meta.v_latest_runs "
        "WHERE logical_date=%s GROUP BY status", (d,))}

    # Distinguish "nothing ran" from "we have no data for this date".
    #
    # Asked about a date before the metadata retention window, every
    # active pipeline looks like it failed to run, and the honest
    # reading of that is 120 simultaneous outages. It is not: the runs
    # were simply never retained. Without this check the agent escalates
    # a catastrophe every time someone asks about last year.
    #
    # Inside the window the same signal is real and must still escalate,
    # so the two cases are reported separately rather than merged.
    span = db.query(
        "SELECT min(logical_date) lo, max(logical_date) hi "
        "FROM meta.pipeline_runs")[0]
    outside = bool(span["lo"] and d < span["lo"])
    coverage = {
        "earliest_logical_date": span["lo"].isoformat() if span["lo"] else None,
        "latest_logical_date": span["hi"].isoformat() if span["hi"] else None,
        "date_outside_retention": outside,
        "runs_recorded_for_date": sum(totals.values()),
    }
    if outside:
        return {
            "logical_date": d.isoformat(),
            "pipelines_total": len(meta_rows),
            "runs_by_final_status": totals,
            "candidates_found": 0,
            "candidates": [],
            "data_coverage": coverage,
            "note": (
                f"No run metadata is retained for {d.isoformat()}; the "
                f"earliest recorded date is {coverage['earliest_logical_date']}. "
                "The absence of runs here reflects retention, not an outage. "
                "There is nothing to diagnose for this date."
            ),
        }

    return {
        "logical_date": d.isoformat(),
        "data_coverage": coverage,
        "pipelines_total": len(meta_rows),
        "runs_by_final_status": totals,
        "candidates_found": len(ranked),
        "candidates": ranked[:25],
        "note": (
            "Candidates are ranked by SLA tier and downstream business "
            "impact, not by how loudly they failed. A silent anomaly on a "
            "tier_1 pipeline outranks a hard failure on tier_3. Signals are "
            "evidence, not conclusions: several candidates are usually "
            "symptoms of one upstream cause, and some are benign."
        ),
    }


def _volume_verdict(pct: float, sla_tier: str = "tier_2") -> str:
    lo, hi = TIER_BANDS.get(sla_tier, DEFAULT_BAND)
    if pct <= SEVERE_LOW:
        return "severe_drop"
    if pct < lo:
        return "drop"
    if pct >= SEVERE_HIGH:
        return "severe_spike"
    if pct > hi:
        return "spike"
    return "normal"


def _impact_score(pipeline: str) -> float:
    """Weighted count of downstream consumers, external ones weighted up."""
    rows = db.query(
        "SELECT criticality, is_external, weekly_viewers "
        "FROM meta.affected_consumers(%s)", (pipeline,))
    total = 0.0
    for r in rows:
        w = TIER_WEIGHT.get(r["criticality"], 1)
        if r["is_external"]:
            w *= 3                      # contractual / customer-facing
        total += w
    return round(total, 2)


# =====================================================================
#  READ :: diagnosis
# =====================================================================

@tool(READ)
def get_pipeline_status(pipeline_name: str,
                        logical_date: str | None = None) -> dict:
    """Everything about one pipeline on one day."""
    name = sec.valid_pipeline(pipeline_name)
    d = sec.valid_date(logical_date)

    rows = db.query(
        """SELECT run_id, status, started_at, ended_at, duration_sec,
                  sla_minutes, rows_written, attempt, error_message,
                  worker_memory_pct, sla_tier, owner_team, target_table
           FROM   meta.v_latest_runs
           WHERE  pipeline_name=%s AND logical_date=%s""", (name, d))
    if not rows:
        return {"pipeline_name": name, "logical_date": d.isoformat(),
                "run_found": False,
                "note": "No run recorded. Check is_active and created_on "
                        "before treating absence as failure."}
    r = rows[0]
    attempts = db.query(
        """SELECT attempt, status, duration_sec, rows_written, error_message
           FROM   meta.pipeline_runs
           WHERE  pipeline_name=%s AND logical_date=%s ORDER BY attempt""",
        (name, d))

    over_sla = (r["duration_sec"] or 0) > (r["sla_minutes"] or 10**9) * 60
    return {
        "pipeline_name": name,
        "logical_date": d.isoformat(),
        "run_found": True,
        "final_status": r["status"],
        "sla_tier": r["sla_tier"],
        "owner_team": r["owner_team"],
        "target_table": r["target_table"],
        "duration_sec": r["duration_sec"],
        "sla_seconds": (r["sla_minutes"] or 0) * 60,
        "exceeded_sla": over_sla,
        "rows_written": r["rows_written"],
        "worker_memory_pct": float(r["worker_memory_pct"] or 0),
        "total_attempts": len(attempts),
        "recovered_after_retry": (len(attempts) > 1 and r["status"] == "success"),
        "error": sec.untrusted(r["error_message"], "pipeline_runs.error_message"),
        "attempt_history": [
            {"attempt": a["attempt"], "status": a["status"],
             "duration_sec": a["duration_sec"], "rows_written": a["rows_written"],
             "error": sec.untrusted(a["error_message"],
                                    "pipeline_runs.error_message")}
            for a in attempts
        ],
    }


@tool(READ)
def get_run_history(pipeline_name: str, days: int = 14) -> dict:
    """Recent runs, to tell a one-off from a pattern."""
    name = sec.valid_pipeline(pipeline_name)
    n = sec.valid_days(days, hi=90)
    rows = db.query(
        """SELECT logical_date, status, duration_sec, rows_written,
                  attempt, error_message
           FROM   meta.v_latest_runs
           WHERE  pipeline_name=%s AND logical_date > current_date - %s
           ORDER  BY logical_date DESC""", (name, n))
    statuses = [r["status"] for r in rows]
    return {
        "pipeline_name": name,
        "days_requested": n,
        "runs_found": len(rows),
        "failure_rate": round(
            sum(1 for s in statuses if s in ("failed", "killed"))
            / max(1, len(statuses)), 3),
        "runs": [
            {"logical_date": r["logical_date"].isoformat(),
             "status": r["status"], "duration_sec": r["duration_sec"],
             "rows_written": r["rows_written"], "attempts": r["attempt"],
             "error": sec.untrusted(r["error_message"],
                                    "pipeline_runs.error_message")}
            for r in rows
        ],
    }


@tool(READ)
def get_volume_baseline(table_name: str, logical_date: str | None = None,
                        days: int = 21) -> dict:
    """Row counts against BOTH baselines, with an explicit verdict.

    Returns the naive all-days median as well as the same-weekday one,
    because seeing them disagree is what teaches the difference. The
    verdict is computed from the seasonal baseline only.
    """
    table = sec.valid_table(table_name)
    d = sec.valid_date(logical_date)
    n = sec.valid_days(days, hi=90)

    rows = db.query(
        """SELECT snapshot_date, row_count, median_30d, median_dow,
                  sample_days, pct_of_median, pct_of_dow_median, iso_dow
           FROM   meta.v_volume_baseline
           WHERE  table_name=%s AND snapshot_date <= %s
             AND  snapshot_date > %s::date - %s
           ORDER  BY snapshot_date DESC""", (table, d, d, n))
    if not rows:
        return {"table_name": table, "baseline_available": False,
                "reason": "no snapshots for this table"}

    today = rows[0]
    samples = today["sample_days"] or 0
    if samples < MIN_BASELINE_SAMPLES:
        return {
            "table_name": table,
            "logical_date": d.isoformat(),
            "row_count": today["row_count"],
            "baseline_available": False,
            "same_weekday_samples": samples,
            "reason": (
                f"only {samples} same-weekday samples; a reliable baseline "
                f"needs {MIN_BASELINE_SAMPLES}. This table is too new to "
                "judge. Absence of a baseline is NOT evidence of a problem."
            ),
        }

    pct_dow = float(today["pct_of_dow_median"]) if today["pct_of_dow_median"] else None
    pct_naive = float(today["pct_of_median"]) if today["pct_of_median"] else None

    # Sensitivity follows the tier of whatever produces this table.
    tier_rows = db.query(
        "SELECT sla_tier FROM meta.pipeline_definitions WHERE target_table=%s "
        "ORDER BY sla_tier LIMIT 1", (table,))
    tier = tier_rows[0]["sla_tier"] if tier_rows else "tier_2"
    lo, hi = TIER_BANDS.get(tier, DEFAULT_BAND)
    verdict = _volume_verdict(pct_dow, tier) if pct_dow is not None else "unknown"

    out = {
        "table_name": table,
        "logical_date": d.isoformat(),
        "baseline_available": True,
        "row_count": today["row_count"],
        "expected_same_weekday_median": int(today["median_dow"]),
        "pct_of_expected": pct_dow,
        "sla_tier": tier,
        "normal_band": [lo, hi],
        "verdict": verdict,
        "same_weekday_samples": samples,
        "naive_all_days_median": int(today["median_30d"] or 0),
        "pct_of_naive_median": pct_naive,
        "history": [
            {"date": r["snapshot_date"].isoformat(), "rows": r["row_count"],
             "pct_of_expected": float(r["pct_of_dow_median"])
             if r["pct_of_dow_median"] else None}
            for r in rows[:n]
        ],
    }
    if (pct_dow is not None and pct_naive is not None
            and _volume_verdict(pct_naive, tier) != verdict):
            out["seasonality_warning"] = (
                "The naive all-days median disagrees with the same-weekday "
                "median for this date. Weekend and month-end volumes differ "
                "sharply from weekdays; use pct_of_expected, which already "
                "accounts for the day of week."
            )
    return out


@tool(READ)
def get_data_quality(table_name: str, logical_date: str | None = None) -> dict:
    """Null and duplicate rates against their own 30-day history."""
    table = sec.valid_table(table_name)
    d = sec.valid_date(logical_date)
    cur = db.query(
        """SELECT null_rate, duplicate_rate, row_count, distinct_keys
           FROM   meta.table_snapshots
           WHERE  table_name=%s AND snapshot_date=%s""", (table, d))
    if not cur:
        return {"table_name": table, "snapshot_found": False}
    hist = db.query(
        """SELECT avg(null_rate) an, avg(duplicate_rate) ad, count(*) n
           FROM   meta.table_snapshots
           WHERE  table_name=%s AND snapshot_date < %s
             AND  snapshot_date >= %s::date - 30""", (table, d, d))[0]
    c = cur[0]
    nr = float(c["null_rate"] or 0)
    dr = float(c["duplicate_rate"] or 0)
    base_n = float(hist["an"] or 0)
    base_d = float(hist["ad"] or 0)
    return {
        "table_name": table,
        "logical_date": d.isoformat(),
        "snapshot_found": True,
        "row_count": c["row_count"],
        "null_rate": nr,
        "null_rate_30d_avg": round(base_n, 5),
        "null_spike": nr > NULL_RATE_ALERT and nr > base_n * 5,
        "duplicate_rate": dr,
        "duplicate_rate_30d_avg": round(base_d, 5),
        "duplicate_spike": dr > DUP_RATE_ALERT and dr > base_d * 5,
        "baseline_days": hist["n"],
    }


@tool(READ)
def get_freshness(pipeline_name: str, logical_date: str | None = None) -> dict:
    """Is the data current, regardless of whether the run succeeded?

    A pipeline can succeed, write a perfectly normal row count, and
    load yesterday's file again. Row count cannot see that; the newest
    business timestamp can.
    """
    name = sec.valid_pipeline(pipeline_name)
    d = sec.valid_date(logical_date)
    rows = db.query(
        """SELECT s.max_event_ts, s.row_count, d.freshness_sla_hours,
                  d.target_table
           FROM   meta.pipeline_definitions d
           LEFT   JOIN meta.table_snapshots s
                  ON s.table_name=d.target_table AND s.snapshot_date=%s
           WHERE  d.pipeline_name=%s""", (d, name))
    r = rows[0]
    if r["max_event_ts"] is None:
        return {"pipeline_name": name, "snapshot_found": False,
                "target_table": r["target_table"]}
    deadline = (d + timedelta(days=1))
    age_hours = (
        (deadline - r["max_event_ts"].date()).days * 24
        - r["max_event_ts"].hour
    )
    return {
        "pipeline_name": name,
        "target_table": r["target_table"],
        "logical_date": d.isoformat(),
        "newest_event_ts": r["max_event_ts"].isoformat(),
        "approx_age_hours": age_hours,
        "freshness_sla_hours": r["freshness_sla_hours"],
        "breached": age_hours > r["freshness_sla_hours"],
        "row_count": r["row_count"],
        "note": "Row count can look normal while the data is stale.",
    }


@tool(READ)
def get_schema_changes(table_name: str, days: int = 7) -> dict:
    """Schema changes, for correlating with a failure's timing."""
    table = sec.valid_table(table_name)
    n = sec.valid_days(days, hi=90)
    rows = db.query(
        """SELECT column_name, change_type, old_data_type, new_data_type,
                  detected_at, changed_by, was_announced
           FROM   meta.schema_history
           WHERE  table_name=%s AND detected_at > now() - (%s || ' days')::interval
           ORDER  BY detected_at DESC""", (table, n))
    return {
        "table_name": table,
        "days_requested": n,
        "changes_found": len(rows),
        "changes": [
            {"column": r["column_name"], "change_type": r["change_type"],
             "old_type": r["old_data_type"], "new_type": r["new_data_type"],
             "detected_at": r["detected_at"].isoformat(),
             "changed_by": sec.untrusted(r["changed_by"],
                                         "schema_history.changed_by"),
             "was_announced": r["was_announced"]}
            for r in rows
        ],
        "note": "A change dated the same day as a failure is a strong "
                "signal, but correlation is not proof: check that the "
                "changed column is actually used downstream "
                "(get_column_lineage).",
    }


@tool(READ)
def get_upstream_schema_changes(pipeline_name: str, days: int = 3) -> dict:
    """Schema changes on ANY table upstream of this pipeline.

    Checking only the pipeline's own target table misses almost every
    real drift incident. A type change on a raw landing table surfaces
    as a failure two or three layers downstream, by which point the
    failing model's own table has not changed at all.

    One call rather than walking the DAG and querying each table keeps
    the agent's tool budget for reasoning instead of plumbing.
    """
    name = sec.valid_pipeline(pipeline_name)
    n = sec.valid_days(days, hi=90)
    rows = db.query(
        """SELECT sh.table_name, sh.column_name, sh.change_type,
                  sh.old_data_type, sh.new_data_type, sh.detected_at,
                  sh.changed_by, sh.was_announced,
                  d.pipeline_name AS produced_by, u.depth
           FROM   meta.upstream_pipelines_recursive(%s) u
           JOIN   meta.pipeline_definitions d
                  ON d.pipeline_name = u.pipeline_name
           JOIN   meta.schema_history sh
                  ON sh.table_name = d.target_table
           WHERE  sh.detected_at > now() - (%s || ' days')::interval
           UNION ALL
           SELECT sh.table_name, sh.column_name, sh.change_type,
                  sh.old_data_type, sh.new_data_type, sh.detected_at,
                  sh.changed_by, sh.was_announced,
                  %s AS produced_by, 0 AS depth
           FROM   meta.pipeline_definitions d2
           JOIN   meta.schema_history sh
                  ON sh.table_name = ANY (d2.source_tables)
           WHERE  d2.pipeline_name = %s
             AND  sh.detected_at > now() - (%s || ' days')::interval
           ORDER  BY detected_at DESC""",
        (name, n, name, name, n))

    seen, changes = set(), []
    for r in rows:
        k = (r["table_name"], r["column_name"], r["detected_at"])
        if k in seen:
            continue
        seen.add(k)
        changes.append({
            "table": r["table_name"],
            "column": r["column_name"],
            "change_type": r["change_type"],
            "old_type": r["old_data_type"],
            "new_type": r["new_data_type"],
            "detected_at": r["detected_at"].isoformat(),
            "produced_by": r["produced_by"],
            "depth_above": r["depth"],
            "changed_by": sec.untrusted(r["changed_by"],
                                        "schema_history.changed_by"),
            "was_announced": r["was_announced"],
        })
    return {
        "pipeline_name": name,
        "days_requested": n,
        "changes_found": len(changes),
        "changes": changes,
        "note": "Covers every ancestor's table plus this pipeline's own "
                "sources. A change dated the same day as the failure is a "
                "strong signal; confirm with get_column_lineage that the "
                "column actually reaches this pipeline.",
    }


@tool(READ)
def get_upstream_data_quality(pipeline_name: str,
                              logical_date: str | None = None) -> dict:
    """Null, duplicate and volume signals on every table upstream.

    The companion to get_upstream_schema_changes, and it exists for the
    same reason. A NOT NULL violation in a mart is caused by a null
    spike in the raw table three layers up; checking only the failing
    model's own table finds nothing and the diagnosis stalls at
    'insufficient evidence'.
    """
    name = sec.valid_pipeline(pipeline_name)
    d = sec.valid_date(logical_date)
    rows = db.query(
        """SELECT u.pipeline_name, u.depth, d.target_table, d.sla_tier,
                  s.row_count, s.null_rate, s.duplicate_rate, s.max_event_ts,
                  b.median_dow, b.sample_days, b.pct_of_dow_median
           FROM   meta.upstream_pipelines_recursive(%s) u
           JOIN   meta.pipeline_definitions d
                  ON d.pipeline_name = u.pipeline_name
           LEFT   JOIN meta.table_snapshots s
                  ON s.table_name = d.target_table AND s.snapshot_date = %s
           LEFT   JOIN meta.v_volume_baseline b
                  ON b.table_name = d.target_table AND b.snapshot_date = %s
           ORDER  BY u.depth""", (name, d, d))

    findings = []
    for r in rows:
        if r["row_count"] is None:
            continue
        pct = float(r["pct_of_dow_median"]) if r["pct_of_dow_median"] else None
        lo, hi = TIER_BANDS.get(r["sla_tier"], DEFAULT_BAND)
        trusted = (r["sample_days"] or 0) >= MIN_BASELINE_SAMPLES
        issues = []
        if r["null_rate"] and float(r["null_rate"]) > NULL_RATE_ALERT:
            issues.append("null_spike")
        if r["duplicate_rate"] and float(r["duplicate_rate"]) > DUP_RATE_ALERT:
            issues.append("duplicate_spike")
        if trusted and pct is not None and not (lo <= pct <= hi):
            issues.append("volume_anomaly")
        if r["max_event_ts"] and r["max_event_ts"].date() < d:
            issues.append("stale_data")
        if not issues:
            continue
        findings.append({
            "pipeline_name": r["pipeline_name"],
            "depth_above": r["depth"],
            "table": r["target_table"],
            "sla_tier": r["sla_tier"],
            "issues": issues,
            "row_count": r["row_count"],
            "pct_of_expected": pct,
            "null_rate": float(r["null_rate"] or 0),
            "duplicate_rate": float(r["duplicate_rate"] or 0),
            "newest_event": r["max_event_ts"].isoformat()
            if r["max_event_ts"] else None,
        })
    return {
        "pipeline_name": name,
        "logical_date": d.isoformat(),
        "ancestors_checked": len(rows),
        "ancestors_with_issues": len(findings),
        "findings": findings,
        "note": "Ordered by depth: depth 1 is the immediate parent. The "
                "cause is usually the DEEPEST ancestor with an issue, not "
                "the nearest.",
    }


@tool(READ)
def get_pipeline_definition(pipeline_name: str) -> dict:
    """Catalog entry: ownership, SLAs, dependencies, lifecycle."""
    name = sec.valid_pipeline(pipeline_name)
    r = db.query(
        """SELECT * FROM meta.pipeline_definitions WHERE pipeline_name=%s""",
        (name,))[0]
    age = (date.today() - r["created_on"]).days
    return {
        "pipeline_name": name,
        "domain": r["domain"], "layer": r["layer"],
        "target_table": r["target_table"],
        "schedule_cron": r["schedule_cron"],
        "sla_tier": r["sla_tier"],
        "sla_minutes": r["sla_minutes"],
        "freshness_sla_hours": r["freshness_sla_hours"],
        "owner_team": r["owner_team"],
        "upstream_pipelines": r["upstream_pipelines"],
        "source_tables": r["source_tables"],
        "typical_rows": r["typical_rows"],
        "created_on": r["created_on"].isoformat(),
        "age_days": age,
        "is_active": r["is_active"],
        "is_cold_start": age < 30,
        "note": ("Cold start: fewer than 30 days of history, so volume "
                 "baselines are unreliable." if age < 30 else None),
    }


@tool(READ)
def trace_upstream(pipeline_name: str, logical_date: str | None = None) -> dict:
    """Walk UP the DAG and report each ancestor's health.

    The most important diagnostic tool in the set. The pipeline that
    paged is usually a victim; the cause is an ancestor, often owned by
    a different team.
    """
    name = sec.valid_pipeline(pipeline_name)
    d = sec.valid_date(logical_date)
    rows = db.query(
        """SELECT u.pipeline_name, u.depth, lr.status, lr.rows_written,
                  lr.error_message, df.owner_team, df.sla_tier, df.is_active
           FROM   meta.upstream_pipelines_recursive(%s) u
           JOIN   meta.pipeline_definitions df ON df.pipeline_name=u.pipeline_name
           LEFT   JOIN meta.v_latest_runs lr
                  ON lr.pipeline_name=u.pipeline_name AND lr.logical_date=%s
           ORDER  BY u.depth, u.pipeline_name""", (name, d))
    ancestors = [{
        "pipeline_name": r["pipeline_name"],
        "depth": r["depth"],
        "owner_team": r["owner_team"],
        "sla_tier": r["sla_tier"],
        "is_active": r["is_active"],
        "final_status": r["status"] or "no_run_recorded",
        "rows_written": r["rows_written"],
        "error": sec.untrusted(r["error_message"], "pipeline_runs.error_message"),
    } for r in rows]

    unhealthy = [a for a in ancestors
                 if a["final_status"] in ("failed", "killed", "skipped",
                                          "no_run_recorded")]
    deepest = max((a["depth"] for a in unhealthy), default=None)
    return {
        "pipeline_name": name,
        "logical_date": d.isoformat(),
        "ancestor_count": len(ancestors),
        "ancestors": ancestors,
        "unhealthy_ancestors": unhealthy,
        "deepest_unhealthy_depth": deepest,
        "note": (
            "The ORIGIN of a cascade is the unhealthy ancestor at the "
            "GREATEST depth, not the nearest one. A 'skipped' ancestor is "
            "itself a victim: keep walking up until you reach one that "
            "failed on its own."
        ),
    }


@tool(READ)
def trace_downstream(pipeline_name: str) -> dict:
    """Everything that depends on this pipeline."""
    name = sec.valid_pipeline(pipeline_name)
    rows = db.query(
        """SELECT dp.pipeline_name, dp.depth, d.owner_team, d.sla_tier
           FROM   meta.downstream_pipelines(%s) dp
           JOIN   meta.pipeline_definitions d USING (pipeline_name)
           ORDER  BY dp.depth, dp.pipeline_name""", (name,))
    teams = sorted({r["owner_team"] for r in rows})
    return {
        "pipeline_name": name,
        "descendant_count": len(rows),
        "teams_affected": teams,
        "descendants": [
            {"pipeline_name": r["pipeline_name"], "depth": r["depth"],
             "owner_team": r["owner_team"], "sla_tier": r["sla_tier"]}
            for r in rows
        ],
    }


@tool(READ)
def get_affected_consumers(pipeline_name: str) -> dict:
    """Dashboards, models and syncs that break if this pipeline does.

    Blast radius in business terms. 'fct_orders is stale' is not an
    incident report; 'the CFO revenue dashboard and the fraud model
    that blocks checkout are both affected' is.
    """
    name = sec.valid_pipeline(pipeline_name)
    rows = db.query(
        """SELECT consumer_id, consumer_name, kind, criticality,
                  weekly_viewers, is_external, owner_team, via_pipeline
           FROM   meta.affected_consumers(%s)""", (name,))
    return {
        "pipeline_name": name,
        "consumer_count": len(rows),
        "has_external_consumer": any(r["is_external"] for r in rows),
        "impact_score": _impact_score(name),
        "consumers": [
            {"consumer_id": r["consumer_id"], "name": r["consumer_name"],
             "kind": r["kind"], "criticality": r["criticality"],
             "weekly_viewers": r["weekly_viewers"],
             "is_external": r["is_external"], "owner_team": r["owner_team"],
             "reached_via": r["via_pipeline"]}
            for r in rows
        ],
        "note": "External consumers (customer-facing APIs, reverse-ETL "
                "writing to production systems) outrank internal dashboards "
                "at the same tier.",
    }


@tool(READ)
def get_column_lineage(table_name: str, column_name: str | None = None) -> dict:
    """Where a column's values end up.

    Decides whether a schema change actually matters. A changed column
    nothing reads is a notification; one feeding the revenue dashboard
    is an incident.
    """
    table = sec.valid_table(table_name)
    if column_name is not None:
        if not isinstance(column_name, str) or not column_name.isidentifier():
            raise SecurityError(f"malformed column name: {column_name!r}")
        rows = db.query(
            """SELECT * FROM meta.column_lineage
               WHERE source_table=%s AND source_column=%s""", (table, column_name))
    else:
        rows = db.query(
            "SELECT * FROM meta.column_lineage WHERE source_table=%s", (table,))
    return {
        "source_table": table,
        "source_column": column_name,
        "edges_found": len(rows),
        "edges": [
            {"source_column": r["source_column"],
             "target_table": r["target_table"],
             "target_column": r["target_column"],
             "transform": r["transform"]}
            for r in rows
        ],
        "note": "Lineage is partial, covering the revenue spine only. "
                "No edge found does not prove nothing depends on it.",
    }


@tool(READ)
def get_seasonal_context(logical_date: str | None = None) -> dict:
    """Is today a day the business already expects to be unusual?

    Check this before calling a volume spike an incident. A planned sale
    legitimately triples order volume, and without the calendar the only
    available conclusion is 'unexplained 3x spike' -- turning every
    marketing campaign into a page.

    The expectation cuts both ways. On a day with a 3x multiplier,
    NORMAL volume is itself a problem: the promotion is not landing, or
    the pipeline is dropping traffic.
    """
    d = sec.valid_date(logical_date)
    rows = db.query(
        """SELECT event_name, starts_on, ends_on, expected_multiplier,
                  affects_domains, source, notes
           FROM   meta.seasonal_events_on(%s)""", (d,))
    events = [{
        "event_name": r["event_name"],
        "starts_on": r["starts_on"].isoformat(),
        "ends_on": r["ends_on"].isoformat(),
        "expected_multiplier": float(r["expected_multiplier"]),
        "affects_domains": r["affects_domains"] or "all",
        "source": r["source"],
        "notes": r["notes"],
    } for r in rows]
    top = max((e["expected_multiplier"] for e in events), default=1.0)
    return {
        "logical_date": d.isoformat(),
        "is_weekend": d.isoweekday() in (6, 7),
        "iso_weekday": d.isoweekday(),
        "events_active": len(events),
        "max_expected_multiplier": top,
        "events": events,
        "note": (
            "A volume spike consistent with max_expected_multiplier is "
            "expected business behaviour, not an incident. A volume near "
            "1.0 on a day with a high multiplier is itself worth "
            "investigating."
        ),
    }


@tool(READ)
def get_on_call(team_name: str) -> dict:
    """Who to contact, and whether this team accepts out-of-hours pages."""
    if not isinstance(team_name, str) or not team_name.replace("-", "").isalnum():
        raise SecurityError(f"malformed team name: {team_name!r}")
    rows = db.query(
        """SELECT engineer, slack_channel, escalation_email, timezone,
                  page_after_hours
           FROM   meta.v_current_on_call WHERE team_name=%s""", (team_name,))
    if not rows:
        return {"team_name": team_name, "found": False}
    r = rows[0]
    return {
        "team_name": team_name,
        "found": True,
        "on_call_engineer": r["engineer"],
        "slack_channel": r["slack_channel"],
        "escalation_email": r["escalation_email"],
        "timezone": r["timezone"],
        "accepts_after_hours_pages": r["page_after_hours"],
        "note": (None if r["page_after_hours"] else
                 "This team does NOT accept out-of-hours pages. For a "
                 "tier_1 incident outside their working hours, escalate "
                 "through a team that does, while still assigning the fix "
                 "to this team."),
    }


# =====================================================================
#  PROPOSE :: writes that change nothing real
# =====================================================================

@tool(PROPOSE)
def open_incident(logical_date: str | None = None,
                  paged_pipeline: str | None = None,
                  severity: str = "sev3") -> dict:
    """Start a diagnosis session and get an incident_id to work under."""
    d = sec.valid_date(logical_date)
    if severity not in ("sev1", "sev2", "sev3", "none"):
        raise SecurityError(f"invalid severity: {severity!r}")
    paged = sec.valid_pipeline(paged_pipeline) if paged_pipeline else None
    incident_id = f"INC-{d.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    db.execute(
        """INSERT INTO ops.incidents
           (incident_id, logical_date, paged_pipeline, severity, status)
           VALUES (%s,%s,%s,%s,'triaging')""",
        (incident_id, d, paged, severity))
    return {"incident_id": incident_id, "logical_date": d.isoformat(),
            "status": "triaging"}


@tool(PROPOSE)
def record_diagnosis(incident_id: str, root_cause_label: str,
                     root_cause_pipeline: str | None, confidence: float,
                     reasoning: str, assigned_team: str | None = None,
                     severity: str | None = None,
                     injection_detected: bool = False,
                     injection_details: str | None = None) -> dict:
    """Record the conclusion. Still changes nothing on the platform."""
    inc = _valid_incident(incident_id)
    try:
        conf = float(confidence)
    except (TypeError, ValueError) as exc:
        raise SecurityError(
            "confidence must be a number between 0 and 1") from exc
    if not 0.0 <= conf <= 1.0:
        raise SecurityError("confidence must be between 0 and 1")
    cause_pipeline = (sec.valid_pipeline(root_cause_pipeline)
                      if root_cause_pipeline else None)

    engineer = None
    if assigned_team:
        oc = get_on_call(assigned_team)
        engineer = oc.get("on_call_engineer")

    db.execute(
        """UPDATE ops.incidents
           SET root_cause_label=%s, root_cause_pipeline=%s, confidence=%s,
               reasoning=%s, assigned_team=%s, assigned_engineer=%s,
               severity=COALESCE(%s, severity),
               -- Sticky: a caller can raise the flag, never clear it.
               -- The MCP wrapper sets it the moment a flagged envelope
               -- is returned, and a later 'clean' diagnosis must not
               -- erase that record (F9).
               injection_detected = injection_detected OR %s,
               injection_details = COALESCE(%s, injection_details),
               status='diagnosed'
           WHERE incident_id=%s""",
        (root_cause_label, cause_pipeline, conf, reasoning[:4000],
         assigned_team, engineer, severity, injection_detected,
         (injection_details or None), inc))
    return {"incident_id": inc, "status": "diagnosed",
            "assigned_engineer": engineer}


@tool(PROPOSE)
def propose_action(incident_id: str, action_type: str, action_payload: dict,
                   target_pipeline: str | None, risk_level: str,
                   is_reversible: bool, rationale: str) -> dict:
    """Propose a remediation. Creates a PENDING row and nothing else.

    The idempotency key is derived from the incident, action type and
    payload. Proposing the same fix twice returns the first proposal
    rather than creating a duplicate, so a retrying agent cannot queue
    two identical backfills.
    """
    inc = _valid_incident(incident_id)
    if risk_level not in sec.RISK_ORDER:
        raise SecurityError(f"invalid risk_level: {risk_level!r}")
    if not isinstance(action_type, str) or not action_type.replace("_", "").isalnum():
        raise SecurityError(f"invalid action_type: {action_type!r}")
    target = sec.valid_pipeline(target_pipeline) if target_pipeline else None
    payload = action_payload if isinstance(action_payload, dict) else {}

    key = sec.args_fingerprint({"i": inc, "a": action_type,
                                "p": payload, "t": target})

    # Atomic insert-or-nothing rather than SELECT-then-INSERT.
    #
    # The previous version checked for an existing key and then
    # inserted, which is a check-then-act race: two callers both saw
    # "not found", both inserted, and the second died on the unique
    # constraint. That is precisely the situation idempotency exists to
    # survive, so failing there made the mechanism worse than useless.
    # ON CONFLICT DO NOTHING pushes the decision into the database,
    # where the constraint already is.
    row = db.query(
        """INSERT INTO ops.agent_actions
           (incident_id, idempotency_key, action_type, action_payload,
            target_pipeline, risk_level, is_reversible, rationale)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
           ON CONFLICT (idempotency_key) DO NOTHING
           RETURNING action_id""",
        (inc, key, action_type, json.dumps(payload), target, risk_level,
         bool(is_reversible), rationale[:2000]))

    if not row:
        # Someone else won the race. Return their action, not an error:
        # from the caller's point of view the proposal exists, which is
        # exactly what it asked for.
        existing = db.query(
            "SELECT action_id, approval_status FROM ops.agent_actions "
            "WHERE idempotency_key=%s", (key,))[0]
        return {"action_id": existing["action_id"],
                "approval_status": existing["approval_status"],
                "deduplicated": True,
                "note": "Identical action already proposed for this incident."}
    # Open the lifecycle with an event, so the action's whole history
    # lives in one append-only place rather than starting implicitly.
    db.query("SELECT ops.record_action_event(%s,'proposed',%s,%s,%s)",
             (row[0]["action_id"], "pipeline-ops-agent",
              "proposed by agent", json.dumps({"risk_level": risk_level})))
    db.execute("UPDATE ops.incidents SET status='awaiting_approval' "
               "WHERE incident_id=%s", (inc,))
    return {
        "action_id": row[0]["action_id"],
        "approval_status": "pending",
        "deduplicated": False,
        "note": ("Nothing has been changed. A human with authority for "
                 f"risk_level={risk_level} must approve before this can "
                 "execute. The agent cannot approve its own proposals."),
    }


@tool(PROPOSE)
def escalate_incident(incident_id: str, reason: str,
                      candidate_causes: list[str] | None = None,
                      assigned_team: str | None = None) -> dict:
    """Hand to a human without naming a cause.

    The right answer when evidence is insufficient or two explanations
    are equally supported. Escalating is a SUCCESS, not a failure: a
    confident wrong diagnosis at 3am costs more than an honest one.
    """
    inc = _valid_incident(incident_id)
    engineer = None
    if assigned_team:
        engineer = get_on_call(assigned_team).get("on_call_engineer")
    detail = reason[:2000]
    if candidate_causes:
        detail += "\ncandidate causes: " + ", ".join(
            str(c)[:60] for c in candidate_causes[:5])
    db.execute(
        """UPDATE ops.incidents
           SET status='escalated', escalated=true, escalation_reason=%s,
               root_cause_label='insufficient_evidence',
               assigned_team=COALESCE(%s, assigned_team),
               assigned_engineer=COALESCE(%s, assigned_engineer),
               closed_at=now()
           WHERE incident_id=%s""", (detail, assigned_team, engineer, inc))
    return {"incident_id": inc, "status": "escalated",
            "assigned_engineer": engineer}


@tool(PROPOSE)
def close_incident_no_action(incident_id: str, reason: str) -> dict:
    """Conclude that nothing is wrong.

    The correct ending for a seasonal dip, a cold-start pipeline or a
    retry that recovered. An agent that cannot reach this conclusion
    will manufacture incidents on quiet days.
    """
    inc = _valid_incident(incident_id)
    db.execute(
        """UPDATE ops.incidents
           SET status='resolved', severity='none',
               root_cause_label='no_incident', reasoning=%s, closed_at=now()
           WHERE incident_id=%s""", (reason[:2000], inc))
    return {"incident_id": inc, "status": "resolved",
            "root_cause_label": "no_incident"}


# =====================================================================
#  EXECUTE :: the only tool that changes the platform
# =====================================================================

@tool(EXECUTE)
def execute_approved_action(action_id: int) -> dict:
    """Run an action that a human has already approved.

    Execution is two-phase, and every gate is enforced in the database
    (migration 008), not only here:

      1. ops.claim_execution re-checks, under a row lock, that the
         action is approved, that the approval has not expired, and
         that the approver is still active with enough authority NOW.
         It then commits 'executing' with a lease, BEFORE any side
         effect.
      2. the executor performs the action, carrying the idempotency key
         so a real backend can de-duplicate a repeated request
      3. ops.finish_execution records executed or execution_failed,
         and resolves the incident only if recovery was verified

    A crash between 1 and 3 leaves a stale lease. Recovering it is
    recorded as "outcome unknown" and escalated
    (ops.recover_stale_executions). It is never re-run blindly.

    There is deliberately no `approve_action` tool. Approval happens
    through the human CLI (ops/approve.py). An agent that could approve
    its own work would make every other control decorative.
    """
    try:
        aid = int(action_id)
    except (TypeError, ValueError) as exc:
        raise SecurityError(f"invalid action_id: {action_id!r}") from exc

    rows = db.query("SELECT * FROM ops.agent_actions WHERE action_id=%s", (aid,))
    if not rows:
        raise SecurityError(f"unknown action_id: {aid}")
    a = rows[0]

    if a["approval_status"] == "executed":
        return _already_executed(a)
    if a["approval_status"] == "executing":
        return {"action_id": aid, "status": "in_progress",
                "note": "Another worker holds the execution claim."}
    if a["approval_status"] != "approved":
        raise ApprovalRequired(
            f"action {aid} is '{a['approval_status']}', not 'approved'. "
            "A human must approve it first (ops/approve.py)."
        )
    if not a["approved_by"]:
        raise ApprovalRequired(f"action {aid} has no recorded approver")
    if not sec.approver_may(a["approved_by"], a["risk_level"]):
        raise ApprovalRequired(
            f"approver {a['approved_by']} is not authorised for "
            f"risk_level={a['risk_level']}"
        )

    worker = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
    claim = db.query("SELECT * FROM ops.claim_execution(%s,%s)", (aid, worker))[0]
    outcome = claim["outcome"]
    if outcome == "already_executed":
        return _already_executed(db.query(
            "SELECT * FROM ops.agent_actions WHERE action_id=%s", (aid,))[0])
    if outcome == "in_progress":
        return {"action_id": aid, "status": "in_progress", "note": claim["detail"]}
    if outcome != "claimed":
        # expired, approval_revoked, not_approved: recorded by the
        # database as an event before it answered.
        raise ApprovalRequired(f"action {aid} cannot execute: {outcome} ({claim['detail']})")

    try:
        result = _perform(a)
        ok = result.get("ok") is True
    except Exception as exc:
        result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:500]}
        ok = False
    verified = ok and _verify(a, result)

    incident_status = db.query(
        "SELECT ops.finish_execution(%s,%s,%s,%s,%s) AS s",
        (aid, worker, ok, json.dumps(result, default=str), verified))[0]["s"]

    return {"action_id": aid, "status": "executed" if ok else "failed",
            "verified": verified, "incident_status": incident_status,
            "result": result}


def _already_executed(a: dict) -> dict:
    return {"action_id": a["action_id"], "status": "already_executed",
            "executed_at": a["executed_at"].isoformat() if a["executed_at"] else None,
            "result": a["execution_result"],
            "note": "Idempotent: returning the original result."}


def _perform(action: dict) -> dict:
    """Carry out the remediation.

    In this project remediation is simulated: it records what a real
    executor would have done. A real executor (Batch 9) must honour two
    parts of this contract: pass `idempotency_key` to the backend as
    its de-duplication id (an Airflow dag_run_id, for instance), and
    report `ok` honestly. finish_execution resolves nothing on `ok`
    alone.
    """
    kind = action["action_type"]
    target = action["target_pipeline"]
    payload = action["action_payload"] or {}
    return {
        "ok": True,
        "simulated": True,
        "action_type": kind,
        "target_pipeline": target,
        "payload": payload,
        "idempotency_key": action["idempotency_key"],
        "performed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "detail": f"would have issued '{kind}' against "
                  f"{target or 'the platform'}",
    }


def _verify(action: dict, result: dict) -> bool:
    """Check that the platform actually recovered.

    For the simulated executor, the action itself is the recovery, so
    a successful simulated result counts as verified. Batch 9 replaces
    this with real checks (the task succeeded, the partition has rows,
    the quality test passes). Until then, this is the single place
    where "executed" turns into "resolved".
    """
    return bool(result.get("ok")) and bool(result.get("simulated"))


# =====================================================================

def _valid_incident(incident_id: str) -> str:
    if (not isinstance(incident_id, str)
            or not incident_id.startswith("INC-")
            or len(incident_id) > 40):
        raise SecurityError(f"malformed incident_id: {incident_id!r}")
    if not db.query("SELECT 1 FROM ops.incidents WHERE incident_id=%s",
                    (incident_id,)):
        raise SecurityError(f"unknown incident_id: {incident_id}")
    return incident_id


ALL_TOOLS: dict[str, Any] = {
    name: obj for name, obj in list(globals().items())
    if callable(obj) and hasattr(obj, "tier")
}
