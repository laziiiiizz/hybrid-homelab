"""The lost-resolve scenario must lose the resolve, or say that it did not."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from hl_replay import failsim, replay


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    seen: list[str] = []
    monkeypatch.setattr(failsim, "_heartbeat_until_clear", lambda ep: None)
    monkeypatch.setattr(failsim, "_beat", lambda ep, rec, who: seen.append("event sent"))
    monkeypatch.setattr(failsim, "_ruler_firing", lambda ep: set())
    monkeypatch.setattr(failsim.http, "wait_ready", lambda url: None)
    monkeypatch.setattr(
        failsim, "_wait_delivery", lambda *a: "2099-01-01T00:00:00Z WindowsEventCollectionLost"
    )
    return seen


def _run(calls: list[str]) -> failsim.Result:
    return failsim.f2b_lost_resolve(
        replay.Endpoints(), lambda *a: calls.append(" ".join(a)), silence_s=0
    )


def test_alertmanager_stops_before_the_alert_can_clear(
    calls: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(failsim, "_webhook_open", lambda ep: {"WindowsEventCollectionLost"})
    assert _run(calls).ok
    assert calls == ["stop alertmanager", "event sent", "start alertmanager"]


def test_a_delivered_resolve_fails_the_scenario(
    calls: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(failsim, "_webhook_open", lambda ep: set())
    assert not _run(calls).ok


def test_an_alert_that_never_clears_fails_the_scenario(
    calls: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(failsim, "_webhook_open", lambda ep: {"WindowsEventCollectionLost"})
    monkeypatch.setattr(failsim, "_ruler_firing", lambda ep: {"WindowsEventCollectionLost"})
    monkeypatch.setattr(failsim.time, "sleep", lambda s: None)
    ticks = iter(range(0, 100_000, 60))
    monkeypatch.setattr(failsim.time, "monotonic", lambda: next(ticks))
    assert not _run(calls).ok


@pytest.mark.parametrize("arrives", [True, False])
def test_the_long_outage_passes_only_when_the_event_arrives(
    monkeypatch: pytest.MonkeyPatch, arrives: bool
) -> None:
    seen: list[str] = []

    def send(ep: replay.Endpoints, rec: int) -> datetime:
        seen.append("event sent")
        return datetime(2099, 1, 1, tzinfo=UTC)

    monkeypatch.setattr(failsim, "_group_change", send)
    monkeypatch.setattr(failsim, "_stored", lambda ep, rec, sent: arrives)
    monkeypatch.setattr(failsim.http, "wait_ready", lambda url, timeout=0: None)
    result = failsim.f4_long_loki_outage(
        replay.Endpoints(), lambda *a: seen.append(" ".join(a)), outage_s=0, wait_s=0
    )
    assert result.ok is arrives
    assert seen == ["stop loki", "event sent", "start loki"]
