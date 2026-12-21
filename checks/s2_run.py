"""Usage: python -I s2_run.py BASE OUT.json [--only substr ...]  (stage-2 checks; stage-1 suite: S2STRIP=1 python -I s1_run.py ...)"""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib
s1lib.BASE = sys.argv[1]
import s2_checks, s2_world, s2_gaps
only = sys.argv[sys.argv.index("--only") + 1:] if "--only" in sys.argv else None
res = s1lib.run_checks(s2_checks.REG, only)
slow = list(s1lib.SLOW)
summ = {"total": len(res), "pass": sum(r["result"] == "PASS" for r in res), "fail": sum(r["result"] == "FAIL" for r in res),
        "warn": sum(r["result"] == "WARN" for r in res), "slow_requests": slow[:20], "slow_count": len(slow)}
json.dump({"summary": summ, "results": res}, open(sys.argv[2], "w"), indent=1)
print(json.dumps(summ)); sys.exit(0 if summ["fail"] == 0 and summ["total"] > 0 and not slow else 1)
