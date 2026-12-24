"""The lost-resolve scenario must lose the resolve, or say that it did not."""

from __future__ import annotations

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
