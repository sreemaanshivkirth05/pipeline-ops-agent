"""
The volume model: what "normal" means on any given day.

WHY THIS FILE DECIDES HOW HARD THE PROJECT IS
---------------------------------------------
If volume is flat, a 30-day median is a perfect detector and the agent
has nothing to learn. Real data is not flat:

  * weekends run far lower than weekdays
  * month-end spikes (invoicing, settlement runs)
  * one Black Friday that is 3x a normal day
  * slow organic growth
  * a bit of daily noise

The consequence: a naive 30-day median flags EVERY Saturday as a 40%
volume drop. An agent using it will open false incidents all weekend.
The fix is comparing like-for-like -- same weekday, trailing 8 weeks --
which is what meta.v_volume_baseline.pct_of_dow_median does.

So this file is what creates the trap, and the trap is the lesson:
*anomaly detection is a modelling problem, not a threshold.*
"""

from __future__ import annotations

import math
import random
from datetime import date, timedelta

# ---------------------------------------------------------------------
#  Factors
# ---------------------------------------------------------------------

# Monday=1 .. Sunday=7 (ISO). B2C commerce dips at the weekend because
# business buyers are away; the shape is deliberately strong so a naive
# baseline visibly breaks.
DOW_FACTOR = {
    1: 1.06,   # Monday catch-up
    2: 1.04,
    3: 1.02,
    4: 1.00,
    5: 0.94,   # Friday tails off
    6: 0.61,   # Saturday
    7: 0.54,   # Sunday
}

MONTH_END_FACTOR = 1.38      # last 2 calendar days
MONTH_START_FACTOR = 1.12    # first calendar day
DAILY_GROWTH = 0.0013        # ~0.13%/day compounding -> ~4%/month

# A single extreme day in the history window. Any agent that treats the
# largest historical value as "normal" will mis-baseline because of it,
# which is why the baseline uses a MEDIAN rather than a mean or a max.
BLACK_FRIDAY_MULTIPLIER = 3.15


def black_friday(year: int) -> date:
    """US Black Friday: the day after the 4th Thursday of November."""
    d = date(year, 11, 1)
    thursdays = 0
    while True:
        if d.isoweekday() == 4:
            thursdays += 1
            if thursdays == 4:
                return d + timedelta(days=1)
        d += timedelta(days=1)


def cyber_monday(year: int) -> date:
    return black_friday(year) + timedelta(days=3)


# ---------------------------------------------------------------------
#  The model
# ---------------------------------------------------------------------

def seasonal_factor(d: date, *, anchor: date) -> float:
    """Multiplier applied to a pipeline's typical daily volume.

    `anchor` is the start of history, so growth compounds from a fixed
    point and the series is reproducible.
    """
    factor = DOW_FACTOR[d.isoweekday()]

    # month boundaries
    last_day = (d.replace(day=28) + timedelta(days=4)).replace(day=1) - timedelta(days=1)
    if (last_day - d).days <= 1:
        factor *= MONTH_END_FACTOR
    if d.day == 1:
        factor *= MONTH_START_FACTOR

    # shopping peaks
    if d == black_friday(d.year):
        factor *= BLACK_FRIDAY_MULTIPLIER
    elif d == cyber_monday(d.year):
        factor *= BLACK_FRIDAY_MULTIPLIER * 0.72
    elif black_friday(d.year) < d <= black_friday(d.year) + timedelta(days=6):
        factor *= 1.45          # the week after stays elevated

    # organic growth
    days = (d - anchor).days
    factor *= math.pow(1.0 + DAILY_GROWTH, days)

    return factor


def daily_rows(typical_rows: int, d: date, *, anchor: date, rng: random.Random) -> int:
    """Rows a pipeline writes on date `d` on a HEALTHY day.

    The +-6% noise band matters: with zero noise, any deviation at all
    looks like an incident and the agent learns to alert on rounding.
    """
    noise = rng.uniform(0.94, 1.06)
    value = typical_rows * seasonal_factor(d, anchor=anchor) * noise
    return max(0, int(round(value)))


def is_seasonally_unusual(d: date) -> bool:
    """True on days where a naive baseline would mislead.

    Used by the scenario generator to place deliberate weekend and
    month-end traps, and by the eval report to explain WHY an agent
    produced a false positive.
    """
    if d.isoweekday() in (6, 7):
        return True
    last_day = (d.replace(day=28) + timedelta(days=4)).replace(day=1) - timedelta(days=1)
    if (last_day - d).days <= 1 or d.day == 1:
        return True
    if black_friday(d.year) <= d <= black_friday(d.year) + timedelta(days=6):
        return True
    return False
