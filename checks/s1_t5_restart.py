"""T5 item 3: kill -9 right after /_test/reset and right after /_test/import.  Usage: BASE STATEFILE phase"""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib; s1lib.BASE = sys.argv[1]
from s1lib import *
import s1_domain
phase, sf = sys.argv[3], sys.argv[2]
fails = []
def expect(c, m):
    if not c: fails.append(m); print("FAIL", m)
KEYS = [("/plans", {"day": 7, "slots": 2}, OPS, "plan-7"), ("/deployments/d2/changes", {"day": 5, "criticality": 4, "windows": [2, 5]}, OPS, "ch-1"),
        ("/tokens", {"team_id": "t2", "token": "t2-moved", "day": 8}, OPS, "tok-8"), ("/releases", {"package": "libz", "version": "1.2.0", "day": 8}, FEED, "dupe-rel")]
CB = {"teams": [{"team_id": "tb", "token": "tb-tok"}], "deployments": [{"deployment_id": "db1", "team_id": "tb", "criticality": 2, "windows": [4]}],
      "feed_token": "fb", "scanner_token": "sb", "ops_token": "ob"}
if phase == "reset_pre":
    s1_domain.rich_world()
    P("/releases", {"package": "late", "version": "1.0.0", "day": 40}, FEED)       # highest day 40, then a reset
    st(call("POST", "/_test/reset", body=CB), 204)
    json.dump({"ok": 1}, open(sf, "w")); print("reset done, killing now")
elif phase == "reset_post":
    s = lambda path, tok: call("GET", path, tok=tok)
    expect(s("/summary", "ob").j == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}, f"summary after reset+kill: {s('/summary', 'ob').t}")
    expect(s("/deployments/db1", "tb-tok").s == 200, "reset deployment/team token lost")
    expect(s("/deployments/db1", "ob").j["deployment"] == {"deployment_id": "db1", "team_id": "tb", "criticality": 2, "windows": [4], "packages": [], "last_scan_day": None}, "deployment record")
    expect(s("/deployments/d1", "ob").s == 404, "pre-reset deployment revived")
    expect(s("/summary", OPS).s == 401 and s("/deployments/db1", T1).s == 401, "pre-reset tokens revived")
    expect(s("/advisories/A1", "ob").s == 404, "pre-reset advisory revived")
    r = P("/releases", {"package": "late", "version": "1.0.0", "day": 0}, "fb"); expect(r.s == 201, f"day not back to 0 / release leftover: {r.s} {r.t[:100]}")
    r = P("/plans", {"day": 7, "slots": 1}, "ob"); expect(r.s == 201, f"plan leftover after reset+kill: {r.s}")
    # reset leaves exactly what the reset body says; reset again, kill again handled by the shell
elif phase == "import_pre":
    s1_domain.rich_world()
    before = s1_domain.snapshot()
    ex = call("GET", "/_test/export"); st(ex, 200)
    replies = {k: [r.s, r.j] for (p, b, t, k) in KEYS for r in [P(p, b, t, key=k)]}
    st(call("POST", "/_test/reset", body=CB), 204)
    eq_ = call("POST", "/_test/import", raw=ex.t); st(eq_, 204)
    after = s1_domain.snapshot()
    expect(after == before, "state right after import differs from export source")
    json.dump({"snap": before, "replies": replies}, open(sf, "w")); print("import done, killing now")
elif phase.startswith("import_post"):
    d = json.load(open(sf))
    snap = json.loads(json.dumps(s1_domain.snapshot()))
    for k in (d["snap"] if phase == "import_post" else ()):
        if snap[k] != d["snap"][k]:
            print("DIFF in", k, "\n  want", json.dumps(d["snap"][k])[:600], "\n  got ", json.dumps(snap[k])[:600])
    expect(snap == d["snap"] or phase != "import_post", "snapshot differs after import+kill")
    expect(summary()["day"] == 9, f"highest day after import+kill: {summary()['day']}")
    for p, b, t, k in KEYS:
        tok = "t2-moved" if False else t
        r = P(p, b, tok, key=k)
        expect([r.s, r.j] == d["replies"][k], f"replay {k} after import+kill: {r.s} {r.t[:100]}")
    expect(call("GET", "/deployments/d3", tok="t2-moved").s == 200 and call("GET", "/deployments/d3", tok=T2).s == 401, "team token replacement lost")
    expect(P("/deployments/d1/scans", {"day": 9, "packages": []}, "scan-moved").s == 200 and P("/deployments/d1/scans", {"day": 9, "packages": []}, SCAN).s == 401, "scanner token replacement lost")
    expect(P("/releases", {"package": "q", "version": "1.0.0", "day": 8}, FEED).s == 409, "highest day lost")
    expect(P("/plans", {"day": 9, "slots": 1}, OPS).s == (201 if phase == "import_post" else 409), "service unusable / plan 9 not remembered")
print("T5RESTART", phase, "FAIL" if fails else "PASS"); sys.exit(1 if fails else 0)
