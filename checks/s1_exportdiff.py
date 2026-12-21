import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib; s1lib.BASE = sys.argv[1]
from s1lib import *
import s1_domain
if sys.argv[3] == "pre":
    s1_domain.rich_world()
    P("/deployments/d1/scans", {"day": 9, "packages": [{"package": "libz", "version": "1.1.0"}]}, SCAN, key="zz")
    json.dump(call("GET", "/_test/export").j, open(sys.argv[2], "w"), sort_keys=True)
else:
    a = json.load(open(sys.argv[2])); b = call("GET", "/_test/export").j
    def norm(x): return json.dumps(x, sort_keys=True)
    print("identical" if norm(a) == norm(b) else "DIFFERENT")
    if norm(a) != norm(b):
        for k in a:
            if norm(a[k]) != norm(b.get(k)):
                print("differs in", k, str(a[k])[:300], "||", str(b.get(k))[:300])
        print("keys", sorted(a), sorted(b))
    # does the post-restart export import cleanly and restore the same exposures?
    st(call("POST", "/_test/import", raw=json.dumps(b)), 204)
    print("reimport ok")
