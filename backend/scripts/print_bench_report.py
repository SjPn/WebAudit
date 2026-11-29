import json
import sys
from pathlib import Path

p = Path(sys.argv[1] if len(sys.argv) > 1 else "../data/benchmarks/last-fp-fn-check.json")
d = json.loads(p.read_text(encoding="utf-8-sig"))
print("keys", list(d.keys())[:20])
print("total", d.get("total"), "passed", d.get("passed"), "failed", d.get("failed"))
for r in d.get("results", []):
    print("---", r.get("portal_id"), "passed=", r.get("passed"))
    print(" ", r.get("summary"))
    exp = r.get("expected") or {}
    for s in exp.get("signals") or []:
        print(f"  signal {s.get('id')}: passed={s.get('passed')} n={s.get('matched_count')}")
    missed = exp.get("missed") or []
    if missed:
        print("  MISSED", [m.get("id") for m in missed])
    viol = (r.get("forbidden") or {}).get("violations") or []
    if viol:
        print("  FP VIOLATIONS", viol)
