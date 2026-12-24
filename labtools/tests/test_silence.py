"""HL-03 false-alert model: closed form agrees with simulation; real gaps counted correctly."""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from hl_drill import cli, silence

DAY = 86400.0


def _simulate(rate_per_min: float, days: int, seed: int, w: float = 300, e: float = 60) -> float:
    """Poisson arrivals, evaluations every e at a random phase; count firing episodes per day."""
    rng = random.Random(seed)  # noqa: S311 - simulation, not security
    lam = rate_per_min / 60
    t, events = 0.0, []
    while t < days * DAY:
        t += rng.expovariate(lam)
        events.append(t)
    phase = rng.uniform(0, e)
    episodes, firing, i, last = 0, False, 0, -1e18
    k = 0
    while True:
        ev_t = phase + k * e
        if ev_t > days * DAY:
            break
        while i < len(events) and events[i] <= ev_t:
            last = events[i]
            i += 1
        now_firing = ev_t - last > w
        if now_firing and not firing:
            episodes += 1
        firing = now_firing
        k += 1
    return episodes / days


@pytest.mark.parametrize("rate", [0.5, 1.0])
def test_closed_form_matches_simulation(rate: float) -> None:
    model = silence.poisson_alerts_per_day(rate)
    sim = _simulate(rate, days=60, seed=7)
    assert sim == pytest.approx(model, rel=0.12)


def test_fire_probability_edges() -> None:
    assert silence.fire_probability(300, 300, 60) == 0.0
    assert silence.fire_probability(330, 300, 60) == 0.5
    assert silence.fire_probability(360, 300, 60) == 1.0
    assert silence.fire_probability(9999, 300, 60) == 1.0
    with pytest.raises(ValueError):
        silence.fire_probability(1, 0, 60)


def test_gaps_counts_edges_and_middle() -> None:
    # lines every 60 s for an hour, then a 400 s hole, then lines for another 10 minutes
    t = [i * 60.0 for i in range(61)] + [3600 + 400 + i * 60.0 for i in range(11)]
    rep = silence.gaps(t, 300, 60)
    assert rep.gaps_over_window == 1 and rep.gaps_certain == 1
    assert rep.expected_alerts == 1.0 and rep.longest_gap_s == 400
    assert rep.firing_fraction == pytest.approx(100 / rep.span_s)
    # a window that starts 330 s before the first line adds an edge gap that fires half the time
    edged = silence.gaps(t, 300, 60, start_s=-330)
    assert edged.expected_alerts == pytest.approx(1.5)
    assert silence.gaps(t[:61], 300, 60).expected_alerts == 0.0
    with pytest.raises(ValueError):
        silence.gaps([1.0])


def test_required_rate_is_the_boundary() -> None:
    r = silence.required_rate(1.0)
    assert silence.poisson_alerts_per_day(r) <= 1.0
    assert silence.poisson_alerts_per_day(r * 0.97) > 1.0
    assert silence.required_rate(1 / 30) > r  # stricter target needs more traffic
    with pytest.raises(ValueError):
        silence.required_rate(0)
    with pytest.raises(ValueError):
        silence.required_rate(500)  # above the worst case


def test_profile_and_firing_fraction() -> None:
    flat = silence.profile_alerts_per_day([1.0] * 24)
    assert flat == pytest.approx(silence.poisson_alerts_per_day(1.0))
    quiet_nights = [0.2] * 8 + [3.0] * 16
    assert silence.profile_alerts_per_day(quiet_nights) > silence.profile_alerts_per_day([3.0] * 24)
    assert silence.poisson_firing_fraction(1.0) == pytest.approx(0.006738, rel=1e-3)
    with pytest.raises(ValueError):
        silence.profile_alerts_per_day([1.0] * 23)
    with pytest.raises(ValueError):
        silence.poisson_alerts_per_day(0)


def test_cli_on_an_export_and_the_model(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    export = tmp_path / "loki-export.jsonl"
    base = 1_766_000_000
    rows = [{"ts": str((base + i * 120) * 10**9), "line": "{}"} for i in range(30)]
    rows.append({"ts": str((base + 29 * 120 + 900) * 10**9), "line": "{}"})
    export.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    assert cli.main(["silence", "--export", str(export)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["gaps_certain"] == 1 and out["lines"] == 31
    assert cli.main(["silence", "--rate", "1"]) == 0
    assert json.loads(capsys.readouterr().out)["expected_alerts_per_day"] == pytest.approx(
        6.133, abs=0.01
    )
    assert cli.main(["silence", "--max-per-day", "1"]) == 0
    assert 1.3 < json.loads(capsys.readouterr().out)["required_rate_per_min"] < 1.5
    assert cli.main(["silence", "--profile", "1,2"]) == 2
