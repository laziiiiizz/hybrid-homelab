import random
from pathlib import Path

from hl_detect.engine import evaluate, load_dir

ROOT = Path(__file__).resolve().parent.parent
SCEN = load_dir(ROOT / "fixtures" / "scenarios")


def _sig(alerts: list) -> list[tuple[str, str, str]]:  # type: ignore[type-arg]
    return [(a.rule_id, a.fingerprint, a.severity) for a in alerts]


def test_input_order_does_not_change_alerts() -> None:
    rng = random.Random(20261220)  # noqa: S311
    for sc in SCEN:
        base = _sig(evaluate(sc.events, sc.config, sc.until))
        for _ in range(5):
            shuffled = sc.events[:]
            rng.shuffle(shuffled)
            assert _sig(evaluate(shuffled, sc.config, sc.until)) == base, sc.scenario_id


def test_replaying_every_event_twice_changes_nothing() -> None:
    for sc in SCEN:
        if any(e.record_id is None for e in sc.events):
            continue  # Linux lines without seq cannot be told apart from new events
        base = _sig(evaluate(sc.events, sc.config, sc.until))
        assert _sig(evaluate(sc.events * 2, sc.config, sc.until)) == base, sc.scenario_id
