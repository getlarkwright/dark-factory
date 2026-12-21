import sys, os, json, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib
s1lib.BASE = sys.argv[1]
from s1lib import *
want = json.load(open(sys.argv[2]))
got = {"summary": summary(), "exp": hashlib.md5(json.dumps(allexp()).encode()).hexdigest(), "export": hashlib.md5(call("GET", "/_test/export").t.encode()).hexdigest(),
       "plan_dup": [P("/plans", {"day": d, "slots": 1}, OPS).code for d in (8, 100, 187)]}
bad = [k for k in want if want[k] != got[k]]
print("VERIFY-SCALE", "FAIL " + str(bad) + " " + str(got["summary"]) + " vs " + str(want["summary"]) if bad else "PASS", want["plan_dup"])
sys.exit(1 if bad else 0)
