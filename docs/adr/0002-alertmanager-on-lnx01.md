# ADR 0002: Alertmanager runs on lnx01 beside Prometheus

Status: accepted (2026-12-22). Nothing is deployed; the Azure lab is off.

## Context

`monitoring/prometheus.yml` had no `alerting` block, so HostDown, DiskAlmostFull and DomainControllerServiceDown fired in Prometheus and reached nobody. The routing config and its tests (`monitoring/alertmanager/`) existed, but nothing deployed Alertmanager.

## Decision

- Alertmanager runs on lnx01, the `monitoring` host, as its own systemd service from the distribution package. This follows the existing Prometheus role (apt package, config copied from `monitoring/`, checked in place before restart).
- It listens on `127.0.0.1:9093` only, and the HA cluster port is off. Prometheus is on the same host, so nothing else needs to reach it.
- Silences and notification state persist under `/var/lib/prometheus/alertmanager`. A systemd drop-in sets `Restart=always`.
- Prometheus scrapes it (`job: alertmanager`), and `AlertmanagerUnreachable` fires after 2 minutes down.
- Config is reproducible: CI runs `amtool check-config` and the routing tests on the same file Ansible ships.
- No public exposure and no new Azure resources.

## Alternatives

| Option | For | Against |
|---|---|---|
| lnx01 beside Prometheus (chosen) | No new VM or cost; loopback only; same deployment pattern as Prometheus | Shares lnx01's failure domain |
| A second VM for monitoring | Survives an lnx01 failure | New Azure cost and NSG rules, against the lab's budget |
| Container on lnx01 | Image pinned by digest | Adds a container runtime to a host that runs none today |

## Limitations

- **Shared failure domain.** If lnx01 stops, Prometheus and Alertmanager stop with it, and HostDown for lnx01 is never sent. This design is not highly available, and nothing here claims it is. An external heartbeat (dead man's switch) would cover this, but it needs an outside receiver and is left for later.
- `AlertmanagerUnreachable` cannot be delivered while Alertmanager is down. It is visible in the Prometheus UI only.
- Alerts always go to a local webhook (`127.0.0.1:8080`). Email is optional and off by default. The mail provider then sees the alert text, which includes server names and account IDs.

## Verification

- CI: `promtool check config`, `promtool test rules` (including the new rule) and `amtool check-config`, plus routing tests (10 cases).
- Locally: `labtools` pytest and `check_fit` (F6 now passes).
- On lnx01 after deploy:
  1. `systemctl kill prometheus-alertmanager`; it should be back within 5 s.
  2. Stop it for 3 minutes; the alert should show in Prometheus.
  3. Fire a test alert twice and check one notification (deduplication) and the repeat interval.
