"""Mutate edge logic on a temporary copy and confirm the tests fail. The package is never edited.

Run: python tools/mutation_check.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# (file, original, mutant)
MUTANTS = [
    ("rules.py", "<= cfg.new_account_window_s", "< cfg.new_account_window_s"),
    ("rules.py", "> cfg.brute_force_window_s:", ">= cfg.brute_force_window_s:"),
    ("rules.py", "if len(q) >= cfg.brute_force_threshold", "if len(q) > cfg.brute_force_threshold"),
    ("rules.py", "q.clear()  # one alert per burst", "pass"),
    ("rules.py", "if cur.record_id > prev.record_id + 1", "if cur.record_id > prev.record_id + 2"),
    ("rules.py", "removed = any(", "removed = False and any("),
    (
        "rules.py",
        "if not any(e.action is Action.HEARTBEAT",
        "if False and not any(e.action is Action.HEARTBEAT",
    ),
    ("rules.py", "by_stream[(e.host, e.source.value)]", "by_stream[(e.host, 'x')]"),
    ("rules.py", "by_stream[(e.host, e.source.value)]", "by_stream[('x', e.source.value)]"),
    ("rules.py", "key = (e.host, _account(e))", "key = ('x', _account(e))"),
    (
        "rules.py",
        "if until is not None and (until - last_ev.ts).total_seconds() >= cfg",
        "if until is not None and (until - last_ev.ts).total_seconds() > cfg",
    ),
    ("rules.py", 'e.group is None or e.detail.get("shadow")', "e.group is None"),
    (
        "model.py",
        "return (self.host, self.source.value, self.record_id",
        "return ('x', self.source.value, self.record_id",
    ),
    ("engine.py", "elif _content(first) != _content(e) and", "elif False and"),
    ("privileged.py", '"S-1-5-32-548",  # Account Operators', ""),
    ("hl_identity/checks.py", "e.termination <= self.as_of", "e.termination < self.as_of"),
    ("hl_identity/checks.py", 'r.account_type == "break-glass")', "False)"),
    ("hl_identity/checks.py", "or acc.group_sid in ds.watched_group_sids", ""),
    ("hl_identity/checks.py", "return bool(a.spns) or", "return False or"),
    (
        "hl_identity/checks.py",
        "if r.expires_on is not None and r.expires_on < ds.as_of:",
        "if False:",
    ),
    ("hl_identity/checks.py", "(a.expires is None or a.expires > self.as_of_dt)", "True"),
    ("hl_identity/checks.py", "and m.member_sid not in ds.group_sids", ""),
    ("hl_identity/graph.py", "stack.append((m, (*path, m)))", "pass"),
    (
        "hl_identity/revocation.py",
        "s.taken_at >= rev.decided_at + grace",
        "s.taken_at > rev.decided_at + grace",
    ),
    (
        "hl_identity/revocation.py",
        "if not before or pair not in before[-1].effective:",
        "if not before:",
    ),
    ("hl_identity/revocation.py", "if eff[-1]:", "if False:"),
    ("hl_identity/revocation.py", "s.taken_at - cycles[-1] >= min_gap", "True"),
    ("hl_identity/revocation.py", "if len(cycles) < min_snapshots:", "if len(cycles) < 1:"),
    ("hl_identity/review.py", 'elif holder(ds, exp["MemberSID"]) == reviewer:', "elif False:"),
    (
        "hl_identity/review.py",
        'return "\'" + value if value.startswith(FORMULA_START) else value',
        "return value",
    ),
    ("hl_identity/review.py", 'return f"R-{ds.as_of.isoformat()}-" +', 'return "R-" +'),
    ("hl_identity/model.py", 'if e.status == "Active" and mgr.status != "Active":', "if False:"),
    ("hl_dr/backupset.py", 'or ".." in p.parts', ""),
    ("hl_dr/backupset.py", "return [] if age <= rpo else", "return [] if age < rpo else"),
    ("hl_dr/backupset.py", "for rel in sorted(on_disk - set(listed)):", "for rel in []:"),
    ("hl_dr/backupset.py", "if set_id != root.name:", "if False:"),
    ("hl_dr/backupset.py", "if not listed:", "if False:"),
    ("hl_dr/restore.py", "elif duration > rto:", "elif duration >= rto:"),
    ("hl_dr/restore.py", 'if sha256_file(f) != str(ev.get("sha256", "")).lower():', "if False:"),
    ("hl_dr/restore.py", 'elif sha256_file(f) != entry.get("sha256"):', "elif False:"),
    ("hl_dr/restore.py", "if not mandatory_checks:", "if False:"),
    (
        "hl_identity/review.py",
        'if decision == "KEEP" and exp["Privileged"] == "True" and not reason',
        "if False",
    ),
    # v0.2.0: evidence bundle, scrub, paging, RTO, replay harness
    ("hl_evidence/bundle.py", "for rel in sorted(present - set(listed)):", "for rel in []:"),
    ("hl_evidence/bundle.py", 'or ".." in pp.parts', "or False"),
    ("hl_evidence/bundle.py", "if sha256_file(root / rel) != listed[rel]:", "if False:"),
    ("hl_evidence/scrub.py", '"203.0.113.0/24",', ""),
    ("hl_evidence/scrub.py", "text = _SUB_KEY.sub(sub_repl, text)", "pass"),
    ("hl_evidence/collect.py", "if key not in seen:", "if True:"),
    ("hl_evidence/collect.py", "if len(page) < PAGE:", "if len(page) < PAGE or True:"),
    ("hl_evidence/clock.py", "if mode != 4 or stratum == 0:", "if mode != 4:"),
    ("hl_evidence/clock.py", "((t2 - t1) + (t3 - t4)) / 2", "((t2 - t1) - (t3 - t4)) / 2"),
    ("hl_rto/validate.py", "if prev is not None and t < prev:", "if False:"),
    (
        "hl_rto/validate.py",
        'elif "sync_end" in times and first < times["sync_end"]:',
        "elif False:",
    ),
    (
        "hl_rto/validate.py",
        'times["checks_passed"] - times["destroy_start"]',
        'times["checks_passed"] - times["apply_end"]',
    ),
    ("hl_rto/validate.py", "extra = [a for a in planned if a not in allowed]", "extra = []"),
    ("hl_replay/logqltest.py", 'if seconds(r.get("for", "0s")) != 0:', "if False:"),
    ("hl_replay/logqltest.py", "while t <= end:", "while t < end:"),
    # v0.3.0: identity governance
    (
        "hl_iga/checks.py",
        "if not p.active:\n            continue\n        accts",
        "if False:\n            continue\n        accts",
    ),
    ("hl_iga/checks.py", "if len(accts) > 1:", "if len(accts) > 2:"),
    ("hl_iga/checks.py", "if a.ou_path != want_ou:", "if False:"),
    ("hl_iga/checks.py", "if a.ou_path != w.cfg.disabled_ou:", "if False:"),
    (
        "hl_iga/checks.py",
        "if not w.in_users(a) or w.person_of(a) is not None:",
        "if w.person_of(a) is not None:",
    ),
    ("hl_iga/checks.py", "if p.active and p.title in titles:", "if p.title in titles:"),
    ("hl_iga/checks.py", "for sam in sorted(want - have):", "for sam in []:"),
    ("hl_iga/checks.py", "if a.sam.lower() in allow:", "if True:"),
    (
        "hl_iga/checks.py",
        "if a.enabled:\n            continue\n        held",
        "if False:\n            continue\n        held",
    ),
    (
        "hl_iga/data.py",
        'return group in self.payment_groups and self.payment_group_owner == "HR"',
        "return group in self.payment_groups",
    ),
    (
        "hl_iga/data.py",
        'ous = [p[3:] for p in parts if p.upper().startswith("OU=")]',
        'ous = [p[3:] for p in parts if p.upper().startswith(("OU=", "CN="))]',
    ),
    (
        "hl_iga/proof.py",
        'elif d.decision == "REVOKE" and now:',
        'elif d.decision == "REVOKE" and not now:',
    ),
    ("hl_iga/proof.py", "if not was:", "if False:"),
    ("hl_iga/proof.py", "for sam in sorted(base - rep):", "for sam in []:"),
    (
        "hl_iga/membership.py",
        "if got != [pre + p.department]:",
        "if pre + p.department not in got:",
    ),
    # v0.4.0: drill scoring, reference sync model, certification
    (
        "hl_drill/stats.py",
        "half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom",
        "half = z * math.sqrt(p * (1 - p) / n) / denom",
    ),
    ("hl_drill/stats.py", "rank = math.ceil(q / 100 * len(s))", "rank = round(q / 100 * len(s))"),
    (
        "hl_drill/score.py",
        'event_local = _t(c["time_created"]).timestamp() - off',
        'event_local = _t(c["time_created"]).timestamp() + off',
    ),
    (
        "hl_drill/score.py",
        'first.setdefault(c["change_id"], _t(d["received_at"]))',
        'first[c["change_id"]] = _t(d["received_at"])',
    ),
    ("hl_drill/score.py", 'if d["status"] != "firing" or', "if"),
    (
        "hl_drill/score.py",
        'if "event_record_id" in lab:',
        "if by_rec.get(lab.get('event_record_id')):",
    ),
    ("hl_drill/score.py", "if len(pair) == 1 else None", "if pair else None"),
    ("hl_drill/score.py", 'and _t(d["received_at"]) >= _t(stop)', ""),
    (
        "hl_drill/score.py",
        "else lo <= self.collection_loss_s <= hi",
        "else lo < self.collection_loss_s <= hi",
    ),
    ("hl_drill/score.py", "elif cid in first:", "elif False:"),
    ("hl_iga/reconcile.py", "if a.ou_path != cfg.disabled_ou:", "if False:"),
    (
        "hl_iga/reconcile.py",
        "                    if cfg.is_managed(g):\n"
        '                        add(a.sam, "remove_group", g)\n            else:',
        '                    add(a.sam, "remove_group", g)\n            else:',
    ),
    (
        "hl_iga/reconcile.py",
        "if w.in_users(a) and w.person_of(a) is None and a.enabled:",
        "if w.person_of(a) is None and a.enabled:",
    ),
    (
        "hl_iga/reconcile.py",
        "if key in by:\n                continue",
        "if False:\n                continue",
    ),
    ("hl_iga/campaign.py", "if d.item_id in seen:", "if False:"),
    (
        "hl_iga/campaign.py",
        "            if reviewer.lower() == a.sam.lower():\n",
        "            if False:\n",
    ),
    ("hl_iga/campaign.py", "and (it.privileged or it.sod_conflict)", "and it.privileged"),
    ("hl_iga/campaign.py", "if it.reviewer == UNASSIGNED:", "if False:"),
    (
        "hl_ir/timeline.py",
        'if f.get("MemberSid") != member_sid or f.get("TargetSid") != group_sid:',
        'if f.get("MemberSid") != member_sid:',
    ),
    (
        "hl_ir/timeline.py",
        'when = _t(line["timeCreated"]) - off',
        'when = _t(line["timeCreated"]) + off',
    ),
    ("hl_ir/timeline.py", 'a["status"] == "firing"', "True"),
    ("hl_ir/timeline.py", "when, lab = min(alerts", "when, lab = max(alerts"),
    ("hl_ir/timeline.py", "if b.at and a.at and b.at < a.at:", "if False:"),
    ("hl_ir/timeline.py", "len(rows) == 1 else None", "len(rows) >= 1 else None"),
    (
        "hl_ir/timeline.py",
        '"exposure_s": d("granted", "removed")',
        '"exposure_s": d("alerted", "removed")',
    ),
    ("hl_ir/timeline.py", "elif verified is False:", "elif False:"),
    (
        "hl_iga/reconcile.py",
        "        if not steps:\n            return cur, n - 1",
        "        if True:\n            return cur, n - 1",
    ),
    ("hl_drill/silence.py", "max(0.0, (gap_s - window_s) / eval_s)", "max(0.0, gap_s / eval_s)"),
    (
        "hl_drill/silence.py",
        "gaps_certain=sum(1 for g in diffs if g >= window_s + eval_s)",
        "gaps_certain=0",
    ),
    ("hl_drill/silence.py", "math.exp(-r * w) * (1 - math.exp(-r * e))", "math.exp(-r * w)"),
    ("hl_drill/silence.py", "if start_s is not None:", "if False:"),
    ("hl_drill/silence.py", "max(0.0, g - window_s) for g in diffs", "g for g in diffs"),
    (
        "hl_drill/silence.py",
        "if poisson_alerts_per_day(mid, window_s, eval_s) > max_per_day:\n",
        "if poisson_alerts_per_day(mid, window_s, eval_s) < max_per_day:\n",
    ),
    ("hl_iga/restore.py", "if new.enabled != old.enabled:", "if False:"),
    (
        "hl_iga/restore.py",
        "if dn_to_ou_path(new.dn).lower() != dn_to_ou_path(old.dn).lower():",
        "if False:",
    ),
    (
        "hl_iga/restore.py",
        "lost, extra = sorted(old.groups - new.groups)",
        "lost, extra = sorted(set())",
    ),
    ("hl_iga/restore.py", "sorted(new.groups - old.groups)", "sorted(set())"),
    (
        "hl_iga/restore.py",
        "if key in wanted:\n            continue",
        "if True:\n            continue",
    ),
    ("hl_iga/restore.py", "if person is not None and not person.active:", "if False:"),
    ("hl_iga/restore.py", "if d is not None and key in d:", "if False:"),
    ("hl_iga/restore.py", "or new.manager_sam.lower() != old.manager_sam.lower()", "or False"),
]


def main() -> int:
    base = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    if base.returncode != 0:
        print("BASELINE FAILS: fix the suite before mutating")
        return 2
    repo = next(
        (
            c
            for c in (ROOT.parent / "Hybrid-Homelab", ROOT.parent / "v0.2" / "Hybrid-Homelab")
            if (c / "monitoring").is_dir()
        ),
        None,
    )
    env = dict(os.environ)
    if repo is not None:
        env["HL_REPO_DIR"] = str(repo)  # the temp copy has no sibling Hybrid-Homelab folder
    env.pop("HL_REPLAY_STACK", None)
    killed = 0
    only = os.environ.get("HL_MUT_ONLY")
    for fname, old, new in MUTANTS:
        if only and only not in fname:
            continue
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "pkg"
            shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns("*_cache", "__pycache__"))
            target = work / "src" / (fname if "/" in fname else f"hl_detect/{fname}")
            text = target.read_text(encoding="utf-8")
            if text.count(old) < 1:
                print(f"MISSING {fname}: {old[:50]}")
                return 2
            target.write_text(text.replace(old, new, 1), encoding="utf-8")
            res = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider"],
                cwd=work,
                capture_output=True,
                check=False,
                env=env,
            )
            dead = res.returncode != 0
            killed += dead
            print(f"{'KILLED  ' if dead else 'SURVIVED'} {fname}: {old[:60]}")
    total = sum(1 for m in MUTANTS if not only or only in m[0])
    print(f"{killed}/{total} mutants killed")
    return 0 if killed == total else 1


if __name__ == "__main__":
    sys.exit(main())
