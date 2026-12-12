"""Shared test fixtures, and a guard against the midnight race.

The bug this exists to prevent
------------------------------
Every test module opens with ``TODAY = date.today()``, evaluated once when
pytest imports it. The harness, the catalog and the scenario injectors call
``date.today()`` again when they actually run, which can be a minute later or,
for the full suite, several minutes later.

Almost always those agree. Once a day they do not: a suite that starts at
23:59 injects scenario state keyed to one date and then asserts against
another. What that looks like from the outside is three unrelated behaviour
tests failing with ordinary-looking assertion errors, on a build where nothing
changed. It reproduces for roughly sixty seconds a day and never again, which
is the worst possible failure mode -- long enough to waste an afternoon, short
enough to be dismissed as flakiness.

This was observed once, at 00:09, and could not be reproduced afterwards.
Rather than keep hunting it, the suite now refuses to straddle midnight: it
fails immediately with a message naming the cause, instead of producing three
misleading assertion failures.

``session_date`` is the single date the whole session should use. New tests
should take that fixture rather than calling ``date.today()`` themselves.
"""

from __future__ import annotations

from datetime import date

import pytest

_SESSION_DATE: date | None = None


def pytest_configure(config):
    """Record the date once, before any test module is imported."""
    global _SESSION_DATE
    _SESSION_DATE = date.today()


@pytest.fixture(scope="session")
def session_date() -> date:
    """The logical date for the whole run. Stable by construction."""
    return _SESSION_DATE


@pytest.fixture(autouse=True)
def _reject_midnight_crossing():
    """Fail loudly if the calendar moves mid-session.

    Autouse, so no test has to remember it. The check is a date comparison per
    test, which is free compared with anything that touches the database.
    """
    yield
    if _SESSION_DATE is not None and date.today() != _SESSION_DATE:
        pytest.fail(
            f"the clock crossed midnight during this run "
            f"(started {_SESSION_DATE}, now {date.today()}).\n"
            f"Test modules capture date.today() at import time while the "
            f"harness calls it at run time, so scenario state and assertions "
            f"are now keyed to different days.\n"
            f"This is not a real failure: re-run the suite.",
            pytrace=False,
        )
