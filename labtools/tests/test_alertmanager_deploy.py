"""ADR 0002: Alertmanager on lnx01, loopback only, restarted by systemd, wired into Prometheus."""

from pathlib import Path

import yaml


def _role(repo: Path) -> list[dict[str, object]]:
    tasks = repo / "ansible" / "roles" / "alertmanager" / "tasks" / "main.yml"
    return yaml.safe_load(tasks.read_text(encoding="utf-8"))


def _defaults(repo: Path) -> dict[str, str]:
    path = repo / "ansible" / "roles" / "alertmanager" / "defaults" / "main.yml"
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_listens_on_loopback_with_the_cluster_port_off(repo: Path) -> None:
    assert _defaults(repo)["alertmanager_listen"].startswith("127.0.0.1:")
    args = next(t for t in _role(repo) if t["name"] == "Set the listen address and storage path")
    content = args["ansible.builtin.copy"]["content"]  # type: ignore[index]
    assert "--web.listen-address={{ alertmanager_listen }}" in content
    assert "--cluster.listen-address= " in content


def test_systemd_restarts_it_whenever_it_stops(repo: Path) -> None:
    dropin = next(t for t in _role(repo) if t["name"] == "Restart Alertmanager whenever it stops")
    assert "Restart=always" in dropin["ansible.builtin.copy"]["content"]  # type: ignore[index]


def test_prometheus_sends_alerts_to_the_listen_address_and_scrapes_it(repo: Path) -> None:
    prom = yaml.safe_load((repo / "monitoring" / "prometheus.yml").read_text(encoding="utf-8"))
    port = _defaults(repo)["alertmanager_listen"].rsplit(":", 1)[1]
    configs = [sc for am in prom["alerting"]["alertmanagers"] for sc in am["static_configs"]]
    targets = [t for sc in configs for t in sc["targets"]]
    assert targets == [f"localhost:{port}"]
    jobs = {j["job_name"]: j for j in prom["scrape_configs"]}
    assert jobs["alertmanager"]["static_configs"][0]["targets"] == [f"localhost:{port}"]


def test_the_monitoring_play_deploys_it(repo: Path) -> None:
    plays = yaml.safe_load((repo / "ansible" / "site.yml").read_text(encoding="utf-8"))
    monitoring = next(p for p in plays if p["hosts"] == "monitoring")
    assert monitoring["roles"].index("alertmanager") > monitoring["roles"].index("prometheus")
