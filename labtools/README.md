# labtools

Python tools that test the lab's detection pipeline offline and turn drills into evidence. They use made-up data only: none has run against live logs, a real directory export or a real backup.

| Package | What it does | Command |
|---|---|---|
| `hl_replay` | Sends recorded Windows events through a local Alloy, Loki and Alertmanager; tests the log rules and alert routes; rehearses the detection drill; simulates monitoring failures | `python -m hl_replay {rule-test,routes,replay,drill,failsim}` |
| `hl_drill` | Plans an offline detection drill, builds a live drill's record from DC01's own log, and scores either one: missed changes, false alerts, clock-corrected delay, time to notice lost collection | `python -m hl_drill {plan,record,score,silence}` |
| `hl_evidence` | Collects one drill's logs, alerts, clock offsets and config hashes into a folder, removes secrets, writes and checks `SHA256SUMS` | `python -m hl_evidence {collect,verify}` |
| `hl_rto` | Checks the record of a rebuild drill and computes the recovery time | `python -m hl_rto validate <record>` |
| `hl_ir` | Builds an incident timeline from an evidence folder | `python -m hl_ir {exercise,timeline}` |
| `hl_iga` | Checks joiner, mover, leaver and privileged access against the HR feed | `python -m hl_iga check <folder>` |
| `hl_identity` | Directory hygiene checks, revocation checks and access reviews | `python -m hl_identity check <folder>` |
| `hl_detect` | Detection rules tried on made-up Windows and Linux logs. Reference only: the live rules are in `monitoring/` | `python -m hl_detect run fixtures/scenarios` |
| `hl_dr` | Checks a backup set. Not in use: the lab has no backups | `python -m hl_dr run fixtures/dr` |
| `hl_bench` | Speed and scale measurements on the local machine | `python -m hl_bench` |

## Run the tests

From this folder, with Python 3.11 or newer:

```
python -m pip install -e .[dev]
python -m pytest -q
```

Tests that need the replay stack are skipped unless `HL_REPLAY_STACK=1` is set and the stack is running.

## Replay the pipeline

From the repo root. Start a fresh stack before each replay or drill:

```
docker compose -f monitoring/replay/docker-compose.yml up -d
python -m hl_replay replay monitoring/replay/fixtures --correlator ../Identity-Governance-Lab
docker compose -f monitoring/replay/docker-compose.yml down
```

`--correlator` points at a checkout of the [identity governance lab](https://github.com/laziiiiizz/identity-governance-lab), whose correlator then decides which changes were unapproved. Without it the tool posts known answers, which tests alert delivery but not detection.

Delays measured here are for one machine with made-up traffic. They are not the live lab's detection time.

## Fixtures

Fixtures are generated. Change `tools/make_*fixtures.py` and run it again; `--check` compares without writing. Read [known limitations](docs/known-limitations.md) before relying on a result.
