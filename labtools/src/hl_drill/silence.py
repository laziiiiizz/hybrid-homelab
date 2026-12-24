"""HL-03 false-alert analysis: how often does a quiet but healthy DC look like collection loss?

The rule `absent_over_time({source="windowsevent"}[W])` fires at an evaluation time t when no line
arrived in (t-W, t]. A gap of g seconds between two lines fires at some evaluation if one falls in
(start+W, end); with evaluations every E seconds at an unknown phase that happens with probability
min(1, max(0, (g - W) / E)). Two inputs: real timestamps (a Loki export) or a Poisson model.
"""

from __future__ import annotations

import itertools
import json
import math
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


def fire_probability(gap_s: float, window_s: float, eval_s: float) -> float:
    if window_s <= 0 or eval_s <= 0:
        raise ValueError("window and evaluation interval must be positive")
    return min(1.0, max(0.0, (gap_s - window_s) / eval_s))


@dataclass
class GapReport:
    lines: int
    span_s: float
    gaps_over_window: int
    gaps_certain: int  # long enough to fire whatever the evaluation phase
    expected_alerts: float
    longest_gap_s: float
    firing_fraction: float  # share of the span in which the rule would be firing

    def per_day(self) -> float:
        return self.expected_alerts * 86400 / self.span_s if self.span_s else 0.0


def gaps(
    times_s: list[float],
    window_s: float = 300,
    eval_s: float = 60,
    start_s: float | None = None,
    end_s: float | None = None,
) -> GapReport:
    """Silences in a sorted-or-not list of POSIX seconds; start/end add the edge gaps."""
    t = sorted(times_s)
    if start_s is not None:
        t = [start_s, *t]
    if end_s is not None:
        t = [*t, end_s]
    if len(t) < 2:
        raise ValueError("need at least two points (lines or start/end)")
    diffs = [b - a for a, b in itertools.pairwise(t)]
    span = t[-1] - t[0]
    return GapReport(
        lines=len(times_s),
        span_s=span,
        gaps_over_window=sum(1 for g in diffs if g > window_s),
        gaps_certain=sum(1 for g in diffs if g >= window_s + eval_s),
        expected_alerts=sum(fire_probability(g, window_s, eval_s) for g in diffs),
        longest_gap_s=max(diffs),
        firing_fraction=sum(max(0.0, g - window_s) for g in diffs) / span if span else 0.0,
    )


def poisson_alerts_per_day(rate_per_min: float, window_s: float = 300, eval_s: float = 60) -> float:
    """Expected collection-loss episodes per day for a healthy source with Poisson arrivals."""
    if rate_per_min <= 0:
        raise ValueError("rate must be positive")
    r, w, e = rate_per_min / 60, window_s, eval_s
    # gaps per day r*86400, each fires with E[min(1, (G-w)+/e)] = exp(-r w) (1 - exp(-r e)) / (r e)
    return 86400 / e * math.exp(-r * w) * (1 - math.exp(-r * e))


def poisson_firing_fraction(rate_per_min: float, window_s: float = 300) -> float:
    """Share of time the rule fires: the chance that the last W seconds were empty."""
    return math.exp(-rate_per_min / 60 * window_s)


def profile_alerts_per_day(
    hourly_rates: list[float], window_s: float = 300, eval_s: float = 60
) -> float:
    """Same, with a different Poisson rate (events per minute) for each of 24 hours."""
    if len(hourly_rates) != 24:
        raise ValueError("need 24 hourly rates")
    return sum(poisson_alerts_per_day(r, window_s, eval_s) / 24 for r in hourly_rates)


def required_rate(max_per_day: float, window_s: float = 300, eval_s: float = 60) -> float:
    """Smallest steady rate (events/min), past the worst case, keeping alerts under max_per_day."""
    if max_per_day <= 0:
        raise ValueError("max_per_day must be positive")
    # the curve rises then falls, peaking near one event per window; search past the peak
    lo = hi = 60.0 / window_s
    if poisson_alerts_per_day(hi, window_s, eval_s) <= max_per_day:
        raise ValueError("target is above the worst case; any rate meets it")
    while poisson_alerts_per_day(hi, window_s, eval_s) > max_per_day:
        lo, hi = hi, hi * 2
    for _ in range(80):
        mid = (lo + hi) / 2
        if poisson_alerts_per_day(mid, window_s, eval_s) > max_per_day:
            lo = mid
        else:
            hi = mid
    return hi


def times_from_export(path: Path) -> list[float]:
    """POSIX seconds of every line in an hl_evidence loki-export.jsonl (Loki's ns timestamps)."""
    out = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        if raw.strip():
            out.append(int(json.loads(raw)["ts"]) / 1e9)
    return out


def iso_to_s(text: str) -> float:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
