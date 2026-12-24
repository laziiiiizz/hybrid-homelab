# Offline replay (HL-01)

Requirement IDs (HL-01, HL-03, ...) are defined in [docs/requirements.md](../../docs/requirements.md).

Loki, Alertmanager and the lab webhook in one network namespace (as on LNX01), plus Alloy
running the same pipeline module as DC01, fed recorded synthetic events. No Azure, no
credentials. Ports bind to 127.0.0.1.

```
docker compose -f monitoring/replay/docker-compose.yml up -d
python -m hl_replay rule-test monitoring/loki/tests/collection-loss.rules.test.yml   # HL-03
python -m hl_replay routes monitoring/alertmanager/tests/routes.test.yml             # HL-09
python -m hl_replay replay monitoring/replay/fixtures                                # HL-01, fresh stack only
python -m hl_replay drill drill-plan.json --out drill-out                            # HL-07 rehearsal, about 7.5 min
python -m hl_replay failsim monitoring/replay/docker-compose.yml                      # failure simulations, about 35 min
docker compose -f monitoring/replay/docker-compose.yml down                          # removes all replay data
```

`drill-plan.json` comes from `python -m hl_drill plan --out drill-plan.json`; score the rehearsal with
`python -m hl_drill score --record drill-out/drill-record.json --deliveries drill-out/received.jsonl --offset-s 0`.
`failsim` stops and starts containers in this stack only (about 35 minutes). In F2b
Alertmanager is down while a collection alert clears and fires again, so it still counts the new alert
as already sent. With the collection routes' 10-minute repeat, the alert arrived 147 s after the
restart; with a 1-hour repeat, nothing arrived within 7 minutes (`tools/diagnose_hlrec012.py`).
If `up` fails right after `down`, run `up` again.

`hl_replay` is in the `homelab-labtools` Python project (`pip install -e .[replay]`).
The replay takes about 2.5 minutes, because it waits for the ruler and Alertmanager's timers.
It refuses a stack that already delivered alerts; restart with `down` then `up`.

| File | Purpose |
|---|---|
| `docker-compose.yml` | pinned images (tag + digest); a do-nothing `lnx01` container owns the shared network namespace, so restarting Loki keeps Alertmanager and the webhook reachable |
| `loki-replay.yml` | Loki for replay: multi-tenant so rule tests are isolated, ruler every 15 s |
| `webhook/receiver.py` | stdlib webhook receiver; stores deliveries, serves `GET /received` |
| `fixtures/recorded-events.json` | 35 synthetic events: heartbeat, 4 group changes, 2 lines the pipeline must drop |
| `fixtures/verdicts.json` | sample verdicts in the correlator's contract format (not correlator output) |
| `fixtures/expected-alerts.json` | the exact webhook deliveries one run must produce |
