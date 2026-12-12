"""The estate must be a pure function of its inputs.

Everything downstream assumes this. The database is seeded from one call to
build_estate; the scenarios generate healthy volumes from another, in a
different process. If the two disagree, fill_healthy_day writes row counts
that do not match the seeded baselines and the platform-health check reports
most of the estate as anomalous -- which the eval then records as a planner
failure, when nothing is wrong with the planner at all.

This was real. build_estate drew from a module-level RNG and did not reseed,
so the first call consumed draws and every later call in the same process
continued from the advanced state. Two calls returned the same 120 pipeline
names with 87 different typical_rows, one of them 11x out. It surfaced only
as test order dependence, which is the kind of signal that gets written off
as flakiness.

These tests are cheap and they fail loudly, which is the point: the cost of
this bug was an afternoon of chasing an eval score that was never the
planner's fault.
"""

from __future__ import annotations

from datetime import date, timedelta

from warehouse import catalog


def _volumes(today: date) -> dict[str, int]:
    return {p.pipeline_name: p.typical_rows for p in catalog.build_estate(today)}


def _tiers(today: date) -> dict[str, str]:
    return {p.pipeline_name: p.sla_tier for p in catalog.build_estate(today)}


def test_repeated_calls_return_identical_volumes(session_date):
    """The regression. Before the reseed, 87 of 120 differed on call two."""
    first = _volumes(session_date)
    second = _volumes(session_date)
    differing = {k: (first[k], second[k]) for k in first if first[k] != second[k]}
    assert not differing, (
        f"build_estate is not deterministic: {len(differing)} pipelines changed "
        f"typical_rows between two calls in the same process, e.g. "
        f"{dict(list(differing.items())[:3])}"
    )


def test_determinism_holds_across_many_calls(session_date):
    """Once, twice and ten times must all agree, not just the first pair."""
    baseline = _volumes(session_date)
    for i in range(8):
        assert _volumes(session_date) == baseline, f"estate drifted on call {i + 3}"


def test_intervening_rng_use_does_not_change_the_estate(session_date):
    """Anything else drawing from the module RNG must not move the estate.

    Other code in this package shares catalog.RNG. If build_estate depended on
    the generator's position, an unrelated caller could silently reshape the
    platform.
    """
    baseline = _volumes(session_date)
    catalog.RNG.random()
    catalog.RNG.sample(range(1000), 50)
    assert _volumes(session_date) == baseline


def test_names_and_tiers_are_stable_too(session_date):
    """Volumes were what broke, but identity and SLA tier matter as much."""
    assert set(_volumes(session_date)) == set(_volumes(session_date))
    assert _tiers(session_date) == _tiers(session_date)


def test_estate_size_is_fixed(session_date):
    assert len(catalog.build_estate(session_date)) == 120


def test_the_date_still_changes_the_estate(session_date):
    """Determinism must not have been bought by ignoring the argument.

    created_on and the cold-start pipelines are derived from `today`, so a
    different date has to produce a different estate. A reseed that made the
    function constant would pass every test above and be just as wrong.
    """
    today = catalog.build_estate(session_date)
    later = catalog.build_estate(session_date + timedelta(days=45))
    assert [p.created_on for p in today] != [p.created_on for p in later], (
        "build_estate ignores its date argument"
    )
