"""Usage: python -I s1_run.py BASE OUT.json [group] [--only substr ...]   groups: functional (default)"""
import sys, os, json
os.environ["BASE"] = sys.argv[1]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib
s1lib.BASE = sys.argv[1]
import s1_contract, s1_domain, s1_t5
out = sys.argv[2]
only = None
if "--only" in sys.argv:
    only = sys.argv[sys.argv.index("--only") + 1:]
reg = s1_contract.REG + s1_domain.REG + s1_t5.REG
res = s1lib.run_checks(reg, only)
slow = list(s1lib.SLOW)
summ = {"total": len(res), "pass": sum(r["result"] == "PASS" for r in res), "fail": sum(r["result"] == "FAIL" for r in res),
        "warn": sum(r["result"] == "WARN" for r in res), "slow_requests": slow[:20], "slow_count": len(slow)}
json.dump({"summary": summ, "results": res}, open(out, "w"), indent=1)
print(json.dumps(summ))
sys.exit(0 if summ["fail"] == 0 and summ["total"] > 0 and not slow else 1)
