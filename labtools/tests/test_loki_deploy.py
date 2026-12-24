"""Loki and the alert receiver on lnx01: same version, rules and addresses the replay proves."""

import re
from pathlib import Path
from typing import Any

import yaml


def _yaml(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _tasks(repo: Path, role: str) -> dict[str, dict[str, Any]]:
    tasks = _yaml(repo / "ansible" / "roles" / role / "tasks" / "main.yml")
    return {t["name"]: t for t in tasks}


def _loki_config(repo: Path) -> dict[str, Any]:
    text = (repo / "ansible" / "roles" / "loki" / "templates" / "loki.yml.j2").read_text("utf-8")
    return yaml.safe_load(re.sub(r"\{\{\s*(\w+)\s*\}\}", r"\1", text))


def test_the_download_is_checked_against_a_pinned_hash(repo: Path) -> None:
    defaults = _yaml(repo / "ansible" / "roles" / "loki" / "defaults" / "main.yml")
    assert re.fullmatch(r"[0-9a-f]{64}", defaults["loki_sha256"])
    fetch = _tasks(repo, "loki")["Download the pinned release"]["ansible.builtin.get_url"]
    assert fetch["checksum"] == "sha256:{{ loki_sha256 }}"


def test_the_replay_runs_the_same_loki_version(repo: Path) -> None:
    defaults = _yaml(repo / "ansible" / "roles" / "loki" / "defaults" / "main.yml")
    compose = (repo / "monitoring" / "replay" / "docker-compose.yml").read_text(encoding="utf-8")
    assert defaults["loki_version"] in compose


def test_labels_and_age_limits_match_the_replay(repo: Path) -> None:
    replay = _yaml(next((repo / "monitoring" / "replay").rglob("loki*.y*ml")))["limits_config"]
    live = _loki_config(repo)["limits_config"]
    assert {k: live[k] for k in replay} == replay


def test_only_the_push_port_leaves_loopback(repo: Path) -> None:
    config = _loki_config(repo)
    assert config["server"]["grpc_listen_address"] == "127.0.0.1"
    assert config["server"]["http_listen_address"] == "loki_listen_address"
    assert config["server"]["http_listen_port"] == 3100


def test_the_receiver_listens_where_alertmanager_sends(repo: Path) -> None:
    unit = _tasks(repo, "alert_receiver")["Install the service"]["ansible.builtin.copy"]["content"]
    host = re.search(r"HL_WEBHOOK_HOST=(\S+)", unit)
    port = re.search(r"HL_WEBHOOK_PORT=(\S+)", unit)
    assert host and port and host[1] == "127.0.0.1"
    am = _yaml(repo / "monitoring" / "alertmanager" / "alertmanager.yml")
    urls = [w["url"] for r in am["receivers"] for w in r.get("webhook_configs", [])]
    assert urls and all(u.startswith(f"http://{host[1]}:{port[1]}/") for u in urls)


def test_the_heartbeat_rule_waits_for_a_correlator(repo: Path) -> None:
    defaults = _yaml(repo / "ansible" / "roles" / "loki" / "defaults" / "main.yml")
    assert defaults["loki_expect_correlator"] is False
    copy = _tasks(repo, "loki")["Copy the correlator heartbeat rule"]
    assert copy["when"] == "loki_expect_correlator | bool"


def test_the_monitoring_play_deploys_both(repo: Path) -> None:
    play = next(p for p in _yaml(repo / "ansible" / "site.yml") if p["hosts"] == "monitoring")
    assert {"alert_receiver", "loki"} <= set(play["roles"])
