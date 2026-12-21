"""Usage: python -I s3_run.py BASE OUT.json [--only substr ...]   (stage-3 checks; stage-1/2 suites: S3STRIP=1 s1_run.py / s2_run.py)"""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib
s1lib.BASE = sys.argv[1]
import s3_checks
only = sys.argv[sys.argv.index("--only") + 1:] if "--only" in sys.argv else None
res = s1lib.run_checks(s3_checks.REG3, only)
slow = list(s1lib.SLOW)
summ = {"total": len(res), "pass": sum(r["result"] == "PASS" for r in res), "fail": sum(r["result"] == "FAIL" for r in res),
        "warn": sum(r["result"] == "WARN" for r in res), "slow_requests": slow[:20], "slow_count": len(slow)}
json.dump({"summary": summ, "results": res}, open(sys.argv[2], "w"), indent=1)
print(json.dumps(summ)); sys.exit(0 if summ["fail"] == 0 and summ["total"] > 0 and not slow else 1)
