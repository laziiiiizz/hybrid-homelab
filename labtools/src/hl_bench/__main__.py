import argparse
import json
import sys
from pathlib import Path

from .bench import main

p = argparse.ArgumentParser(prog="hl_bench")
p.add_argument(
    "--with-stack", action="store_true", help="also time ingest through the replay stack"
)
p.add_argument("--out", type=Path)
a = p.parse_args()
res = main(a.with_stack)
if a.out:
    a.out.write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8")
sys.exit(0)
