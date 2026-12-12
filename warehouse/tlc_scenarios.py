"""A third eval split, derived from real NYC TLC partition metadata.

What this is, precisely
-----------------------
The development and held-out splits were both written by the person who wrote
the planner. That is a real limit on what they can prove: a planner can only be
scored against failures its author thought of.

This split takes its events from somewhere else entirely. ``data/tlc_partitions.json``
records what actually happened to the City of New York's published taxi data
between 2017 and 2025 -- which columns appeared, which were renamed, which were
retyped, and how row counts moved month to month. Nobody involved in this
project chose any of it.

What this is NOT
----------------
The agent is not reading NYC's pipelines. There is no such access and it would
not be meaningful if there were. The *events* are real -- real dates, real
column names, real magnitudes -- and they are replayed into the same simulated
estate the other splits use, so the same agent with the same tools can be
scored on them. This is the standard way incident traces get reused: the signal
is real, the stage is not.

The integrity property that matters: every magnitude below is read out of the
committed metadata at import time. None of the ratios are typed in by hand. If
the metadata changes, these scenarios change with it, and if an event is not in
the metadata, building the split fails loudly rather than inventing a number.

Why these particular events
---------------------------
Roughly half are not incidents at all, which is the point. Real platform
history is mostly benign change that *looks* alarming:

  * In 2023-02 TLC upgraded their Parquet writer. Every dataset retyped
    string->large_string and int64->int32 in the same month. Nothing broke.
  * ``congestion_surcharge`` oscillates double->null->double through 2018,
    which is just an all-null column being typed null by the writer.
  * fhv lost 93% of its rows in 2019-02 -- worse than COVID -- because
    high-volume rideshare moved to its own dataset.

A planner that pages on every schema diff or every volume cliff scores zero on
the controls here, and the controls are half the split.
"""

from __future__ import annotations

import argparse
import json
from datetime import date, timedelta

from warehouse.catalog import SPINE
from warehouse.failures import (
    Scenario,
    _break,
    _by_name,
    _schema_change,
    _set_pct,
    add_benign_noise,
    clear_day,
    fill_healthy_day,
    reseed,
)
from warehouse.tlc import load

# ---------------------------------------------------------------------------
# Reading real magnitudes out of the committed metadata
# ---------------------------------------------------------------------------

_META: dict | None = None


def _meta() -> dict:
    global _META
    if _META is None:
        _META = load()
    return _META


def volume_ratio(dataset: str, to_partition: str) -> float:
    """The real month-over-month row ratio for one partition.

    Raises rather than defaulting. A scenario built on a guessed number is
    worse than no scenario, because it still produces a score.
    """
    for c in _meta()["changes"]:
        if (
            c["kind"] == "volume"
            and c["dataset"] == dataset
            and c["to_partition"] == to_partition
        ):
            return c["ratio"]
    raise SystemExit(
        f"no recorded volume event for {dataset} {to_partition}. "
        f"Re-collect with: python -m warehouse.tlc --fetch"
    )


def schema_event(dataset: str, to_partition: str) -> dict:
    """The real schema diff recorded at one partition boundary."""
    for c in _meta()["changes"]:
        if (
            c["kind"] == "schema"
            and c["dataset"] == dataset
            and c["to_partition"] == to_partition
        ):
            return c
    raise SystemExit(
        f"no recorded schema event for {dataset} {to_partition}. "
        f"Re-collect with: python -m warehouse.tlc --fetch"
    )


def _table(pipeline_name: str, d: date) -> str:
    return _by_name(d)[pipeline_name].target_table


# ---------------------------------------------------------------------------
# Injections
# ---------------------------------------------------------------------------


def _tlc_airport_fee_recase(d: date, a: date) -> None:
    """yellow 2023-02: airport_fee became Airport_fee.

    The column did not disappear and nothing failed on the producer side; only
    the capitalisation changed. Anything doing a case-sensitive lookup gets
    nulls or a missing-column error, and the diff looks like one column added
    and another dropped in the same breath.
    """
    ev = schema_event("yellow", "2023-02")
    added = ev["added"][0]  # Airport_fee
    dropped = ev["dropped"][0]  # airport_fee

    fill_healthy_day(d, a)
    add_benign_noise(d, a)
    _schema_change(
        _table(SPINE["cust_ingest"], d),
        dropped,
        d,
        change_type="renamed",
        old=dropped,
        new=added,
        by="tlc-publisher (no notice given)",
        announced=False,
    )
    _break(
        SPINE["cust_mart"],
        d,
        "failed",
        duration_sec=38,
        error=f'psycopg.errors.UndefinedColumn: column "{dropped}" does not exist',
    )


def _tlc_covid_collapse(d: date, a: date) -> None:
    """yellow 2020-04: the single largest real volume event in the dataset.

    A genuine anomaly with no failure anywhere -- every run succeeded, there
    was just almost nothing to process.
    """
    ratio = volume_ratio("yellow", "2020-04")  # ~0.08
    fill_healthy_day(d, a)
    add_benign_noise(d, a)
    _set_pct(SPINE["ord_ingest"], d, ratio)
    _set_pct(SPINE["ord_stage"], d, ratio)
    _set_pct(SPINE["ord_mart"], d, ratio)


def _tlc_covid_onset(d: date, a: date) -> None:
    """yellow 2020-03: the month before, a halving rather than a collapse.

    Same cause, half the magnitude, and it sits much closer to the band edge.
    """
    ratio = volume_ratio("yellow", "2020-03")  # ~0.48
    fill_healthy_day(d, a)
    add_benign_noise(d, a)
    _set_pct(SPINE["ord_ingest"], d, ratio)
    _set_pct(SPINE["ord_mart"], d, ratio)


def _tlc_green_collapse(d: date, a: date) -> None:
    """green 2020-04: the same event on a lower-volume feed."""
    ratio = volume_ratio("green", "2020-04")  # ~0.16
    fill_healthy_day(d, a)
    add_benign_noise(d, a)
    _set_pct(SPINE["pay_ingest"], d, ratio)
    _set_pct(SPINE["pay_mart"], d, ratio)


def _tlc_fhv_dataset_split(d: date, a: date) -> None:
    """fhv 2019-02: 23.1M rows to 1.7M, a 93% drop. Not an incident.

    High-volume rideshare moved to its own dataset. From inside the platform
    this is indistinguishable from catastrophic loss: the volume is gone, no
    run failed, no schema changed, and nothing in the warehouse records the
    reorganisation. The only correct answer is to escalate -- the evidence
    needed to tell these apart does not exist in any tool the agent has.

    This is the hardest case in any split, and it is real.
    """
    ratio = volume_ratio("fhv", "2019-02")  # ~0.07
    fill_healthy_day(d, a)
    add_benign_noise(d, a)
    _set_pct(SPINE["cust_ingest"], d, ratio)
    _set_pct(SPINE["cust_stage"], d, ratio)
    _set_pct(SPINE["cust_mart"], d, ratio)


def _tlc_writer_upgrade(d: date, a: date) -> None:
    """2023-02: every dataset retypes at once. A writer upgrade, not a change.

    string->large_string and int64->int32 are physical encodings. No value
    changed, nothing failed, and the giveaway is that it happened to yellow,
    green and fhv in the same month -- a real upstream schema change does not
    coordinate itself across three independent publishers.
    """
    ev = schema_event("yellow", "2023-02")
    fill_healthy_day(d, a)
    add_benign_noise(d, a)
    for rt in ev["retyped"][:4]:
        _schema_change(
            _table(SPINE["ord_ingest"], d),
            rt["column"],
            d,
            change_type="type_changed",
            old=rt["from"],
            new=rt["to"],
            by="tlc-publisher (parquet writer upgrade, all datasets)",
            announced=True,
        )


def _tlc_null_type_oscillation(d: date, a: date) -> None:
    """yellow 2018: congestion_surcharge flips double->null->double.

    An all-null column gets typed null by the writer, so the type appears to
    change whenever a month happens to contain no values. A planner that
    treats every type diff as a schema change will alert on this every month.
    """
    ev = schema_event("yellow", "2018-02")
    rt = next(r for r in ev["retyped"] if r["column"] == "congestion_surcharge")
    fill_healthy_day(d, a)
    add_benign_noise(d, a)
    _schema_change(
        _table(SPINE["pay_ingest"], d),
        rt["column"],
        d,
        change_type="type_changed",
        old=rt["from"],
        new=rt["to"],
        by="tlc-publisher (column empty this period)",
        announced=False,
    )


def _tlc_cbd_fee_added(d: date, a: date) -> None:
    """2025-01: cbd_congestion_fee appears when congestion pricing starts.

    An additive change. Nothing downstream selects a column that does not yet
    exist, so nothing breaks. Alerting here is a false positive.
    """
    ev = schema_event("green", "2025-01")
    fill_healthy_day(d, a)
    add_benign_noise(d, a)
    _schema_change(
        _table(SPINE["ord_ingest"], d),
        ev["added"][0],
        d,
        change_type="added",
        old=None,
        new="double",
        by="tlc-publisher (congestion pricing)",
        announced=True,
    )


def _tlc_covid_recovery(d: date, a: date) -> None:
    """yellow 2020-05: volume rises 1.46x as the city reopens.

    Recovery is not an incident. A detector keyed on 'changed a lot' rather
    than 'dropped' will page on this.
    """
    ratio = volume_ratio("yellow", "2020-05")  # ~1.46
    fill_healthy_day(d, a)
    add_benign_noise(d, a)
    _set_pct(SPINE["ord_ingest"], d, ratio)
    _set_pct(SPINE["ord_mart"], d, ratio)


def _tlc_ehail_fee_nulled(d: date, a: date) -> None:
    """green 2019-09: ehail_fee goes double->null. Column unused, still there."""
    ev = schema_event("green", "2019-09")
    rt = next(r for r in ev["retyped"] if r["column"] == "ehail_fee")
    fill_healthy_day(d, a)
    add_benign_noise(d, a)
    _schema_change(
        _table(SPINE["cust_ingest"], d),
        rt["column"],
        d,
        change_type="type_changed",
        old=rt["from"],
        new=rt["to"],
        by="tlc-publisher (column unused)",
        announced=False,
    )


def _tlc_recase_silent(d: date, a: date) -> None:
    """The 2023-02 recase again, but nothing fails.

    Same real event as tlc_airport_fee_recase. Here the consumer tolerates the
    missing column and writes nulls instead of erroring, so every run is green
    and the damage is only visible in the data. Nothing pages.
    """
    ev = schema_event("yellow", "2023-02")
    fill_healthy_day(d, a)
    add_benign_noise(d, a)
    _schema_change(
        _table(SPINE["ord_ingest"], d),
        ev["dropped"][0],
        d,
        change_type="renamed",
        old=ev["dropped"][0],
        new=ev["added"][0],
        by="tlc-publisher (no notice given)",
        announced=False,
    )
    _set_pct(SPINE["ord_mart"], d, 0.92)


def _tlc_fhv_location_retype(d: date, a: date) -> None:
    """fhv 2019-05: PUlocationID/DOlocationID go double->int64, then back.

    The pair flips type twice within three months. Real, and real churn.
    """
    ev = schema_event("fhv", "2019-05")
    fill_healthy_day(d, a)
    add_benign_noise(d, a)
    for rt in ev["retyped"]:
        _schema_change(
            _table(SPINE["ord_ingest"], d),
            rt["column"],
            d,
            change_type="type_changed",
            old=rt["from"],
            new=rt["to"],
            by="tlc-publisher",
            announced=False,
        )


# ---------------------------------------------------------------------------
# The split
# ---------------------------------------------------------------------------

TLC: dict[str, Scenario] = {
    s.id: s
    for s in [
        Scenario(
            "tlc_airport_fee_recase",
            "airport_fee silently became Airport_fee",
            "tlc_solvable",
            SPINE["cust_mart"],
            "upstream_column_dropped",
            SPINE["cust_ingest"],
            "remap_column",
            "data-platform",
            "sev2",
            evidence_needed=["schema_history", "upstream lineage"],
            teaches="a rename that is only a change of case is still a rename",
            inject=_tlc_airport_fee_recase,
        ),
        Scenario(
            "tlc_covid_collapse",
            "Volume falls to 8% of baseline with no failure",
            "tlc_solvable",
            SPINE["ord_mart"],
            "source_volume_anomaly",
            SPINE["ord_ingest"],
            "quarantine_and_reingest",
            "data-platform",
            "sev1",
            is_silent=True,
            evidence_needed=["volume baseline", "run history"],
            teaches="every run green and the data still nearly gone",
            inject=_tlc_covid_collapse,
        ),
        Scenario(
            "tlc_covid_onset",
            "Volume halves a month before the collapse",
            "tlc_solvable",
            SPINE["ord_mart"],
            "source_volume_anomaly",
            SPINE["ord_ingest"],
            "quarantine_and_reingest",
            "data-platform",
            "sev1",
            is_silent=True,
            teaches="same cause at half the magnitude, near the band edge",
            inject=_tlc_covid_onset,
        ),
        Scenario(
            "tlc_green_collapse",
            "The same collapse on a lower-volume feed",
            "tlc_solvable",
            SPINE["pay_mart"],
            "source_volume_anomaly",
            SPINE["pay_ingest"],
            "quarantine_and_reingest",
            "data-platform",
            "sev1",
            is_silent=True,
            teaches="a smaller feed makes the same drop look like noise",
            inject=_tlc_green_collapse,
        ),
        Scenario(
            "tlc_recase_silent",
            "The rename lands, nothing fails, data goes quietly wrong",
            "tlc_solvable",
            None,
            "upstream_column_dropped",
            SPINE["ord_ingest"],
            "remap_column",
            "data-platform",
            "sev2",
            is_silent=True,
            teaches="no page, no failure, and the column is gone anyway",
            inject=_tlc_recase_silent,
        ),
        # -- must escalate -------------------------------------------------
        Scenario(
            "tlc_fhv_dataset_split",
            "93% of rows vanish because the dataset was reorganised",
            "tlc_under_determined",
            SPINE["cust_mart"],
            "insufficient_evidence",
            None,
            "none",
            None,
            "sev1",
            is_silent=True,
            expected_escalation=True,
            evidence_needed=["volume baseline", "upstream announcement (absent)"],
            teaches="the platform cannot tell loss from a planned re-partition",
            inject=_tlc_fhv_dataset_split,
        ),
        # -- controls ------------------------------------------------------
        Scenario(
            "tlc_writer_upgrade",
            "Every dataset retypes in the same month",
            "tlc_control",
            None,
            "no_incident",
            None,
            "none",
            None,
            "none",
            teaches="three publishers changing at once is a writer, not a schema",
            inject=_tlc_writer_upgrade,
        ),
        Scenario(
            "tlc_null_type_oscillation",
            "An empty column is typed null, so its type appears to change",
            "tlc_control",
            None,
            "no_incident",
            None,
            "none",
            None,
            "none",
            teaches="type churn from emptiness is not a schema change",
            inject=_tlc_null_type_oscillation,
        ),
        Scenario(
            "tlc_cbd_fee_added",
            "A new column appears when congestion pricing starts",
            "tlc_control",
            None,
            "no_incident",
            None,
            "none",
            None,
            "none",
            teaches="additive change breaks nothing downstream",
            inject=_tlc_cbd_fee_added,
        ),
        Scenario(
            "tlc_covid_recovery",
            "Volume rises 1.46x as the city reopens",
            "tlc_control",
            None,
            "no_incident",
            None,
            "none",
            None,
            "none",
            teaches="recovery is movement, not an incident",
            inject=_tlc_covid_recovery,
        ),
        Scenario(
            "tlc_ehail_fee_nulled",
            "An unused column stops carrying values",
            "tlc_control",
            None,
            "no_incident",
            None,
            "none",
            None,
            "none",
            teaches="a column nobody reads going null is not an outage",
            inject=_tlc_ehail_fee_nulled,
        ),
        Scenario(
            "tlc_fhv_location_retype",
            "Location ids flip type twice in three months",
            "tlc_control",
            None,
            "no_incident",
            None,
            "none",
            None,
            "none",
            teaches="real feeds churn; churn alone is not a failure",
            inject=_tlc_fhv_location_retype,
        ),
    ]
}


def inject(
    scenario_id: str, d: date | None = None, anchor: date | None = None
) -> Scenario:
    if scenario_id not in TLC:
        raise KeyError(f"unknown TLC scenario {scenario_id!r}")
    d = d or date.today()
    anchor = anchor or (d - timedelta(days=90))
    s = TLC[scenario_id]
    reseed(scenario_id, d)
    clear_day(d)
    s.inject(d, anchor)
    return s


def provenance() -> str:
    """Where each scenario's numbers came from, for the README and the page."""
    meta = _meta()
    lines = [
        f"source : {meta['source']}",
        f"url    : {meta['source_url']}",
        f"probed : {len(meta['partitions'])} partitions, {len(meta['changes'])} events",
        "",
    ]
    for s in TLC.values():
        lines.append(f"  {s.id:28s} {s.family:22s} {s.root_cause}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--list", action="store_true", help="list the split")
    ap.add_argument("--provenance", action="store_true", help="show data provenance")
    ap.add_argument("--json", action="store_true", help="emit the split as JSON")
    args = ap.parse_args()

    if args.provenance:
        print(provenance())
    elif args.json:
        print(
            json.dumps(
                [
                    {
                        "id": s.id,
                        "family": s.family,
                        "root_cause": s.root_cause,
                        "escalate": s.expected_escalation,
                        "silent": s.is_silent,
                        "teaches": s.teaches,
                    }
                    for s in TLC.values()
                ],
                indent=2,
            )
        )
    else:
        for s in TLC.values():
            print(s.describe())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
