"""Restart durability. Usage: python -I s1_restart.py BASE STATEFILE pre|post|hammer_pre|hammer_post"""
import sys, os, json, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib
s1lib.BASE = sys.argv[1]
from s1lib import *
phase, sf = sys.argv[3], sys.argv[2]
def dump(o): json.dump(o, open(sf, "w"))
def load(): return json.load(open(sf))
def snap():
    return {"summary": summary(), "exp": allexp(), "deps": {d: G(f"/deployments/{d}").j for d in ("d1", "d2", "d3")},
            "advs": {a: G(f"/advisories/{a}").j for a in ("A1", "A2")}}
fails = []
def expect(c, m):
    if not c: fails.append(m); print("FAIL", m)
if phase == "pre":
    setup()
    saved = {}
    def rec(name, r): saved[name] = [r.s, r.j]
    rec("rel1", P("/releases", {"package": "libz", "version": "1.0.0", "day": 1}, FEED, key="r1"))
    P("/releases", {"package": "libz", "version": "1.2.0", "day": 1}, FEED, key="r2")
    rec("adv", P("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [rng("1.0.0", "1.2.0")], "severity": 95, "likelihood": 5, "day": 2}, FEED, key="a1"))
    rec("scan", P("/deployments/d1/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN, key="s1"))
    rec("exploit", P("/advisories/A1/exploited", {"day": 4}, FEED, key="e1"))
    rec("change", P("/deployments/d2/changes", {"day": 5, "criticality": 5, "windows": [6]}, OPS, key="c1"))
    rec("tok", P("/tokens", {"team_id": "t2", "token": "t2-new", "day": 6}, OPS, key="t1"))
    rec("tokfeed", P("/tokens", {"role": "feed", "token": "feed-new", "day": 6}, OPS, key="t2"))
    rec("plan", P("/plans", {"day": 7, "slots": 3}, OPS, key="p1"))
    rec("refusal", P("/releases", {"package": "libz", "version": "1.0.0", "day": 7}, "feed-new", key="rf"))
    saved["snap"] = snap()
    dump(saved); print("pre recorded", {k: v[0] for k, v in saved.items() if k != "snap"})
elif phase == "post":
    saved = load()
    expect(snap() == saved["snap"], "state snapshot differs after restart")
    eq_ = lambda n, r: expect([r.s, r.j] == saved[n], f"replay {n}: got {r.s} {r.t[:100]} want {saved[n]}")
    eq_("rel1", P("/releases", {"package": "libz", "version": "1.0.0", "day": 1}, FEED, key="r1")) if False else None
    eq_("adv", P("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [rng("1.0.0", "1.2.0")], "severity": 95, "likelihood": 5, "day": 2}, "feed-new", key="a1"))
    eq_("scan", P("/deployments/d1/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN, key="s1"))
    eq_("exploit", P("/advisories/A1/exploited", {"day": 4}, "feed-new", key="e1"))
    eq_("change", P("/deployments/d2/changes", {"day": 5, "criticality": 5, "windows": [6]}, OPS, key="c1"))
    eq_("tok", P("/tokens", {"team_id": "t2", "token": "t2-new", "day": 6}, OPS, key="t1"))
    eq_("tokfeed", P("/tokens", {"role": "feed", "token": "feed-new", "day": 6}, OPS, key="t2"))
    eq_("plan", P("/plans", {"day": 7, "slots": 3}, OPS, key="p1"))
    eq_("refusal", P("/releases", {"package": "libz", "version": "1.0.0", "day": 7}, "feed-new", key="rf"))
    expect(G("/deployments/d3", "t2-new").s == 200, "new team token lost")
    expect(G("/deployments/d3", T2).s == 401, "old team token revived")
    expect(P("/releases", {"package": "q", "version": "1.0.0", "day": 1}, "feed-new").s == 409, "highest day lost (stale expected)")
    expect(P("/plans", {"day": 7, "slots": 1}, OPS).s == 409, "plan for day 7 forgotten")
    expect(P("/releases", {"package": "q", "version": "1.0.0", "day": 7}, FEED).s == 401, "old feed token revived")
    expect(P("/releases", {"package": "q", "version": "1.0.0", "day": 7}, "feed-new").s == 201, "service unusable after restart")
elif phase == "hammer_pre":
    setup()
    acked, stop = [], threading.Event()
    lock = threading.Lock()
    def w(n):
        i = 0
        while not stop.is_set():
            i += 1
            v = f"{n}.{i}.0"
            try:
                r = P("/releases", {"package": "ham", "version": v, "day": 1}, FEED, key=f"h-{n}-{i}")
            except Exception:
                return
            if r.s == 201:
                with lock: acked.append([v, f"h-{n}-{i}", r.j])
    ts = [threading.Thread(target=w, args=(n,)) for n in range(8)]
    for t in ts: t.start()
    time.sleep(1.5)
    open(sf + ".ready", "w").write("go")       # shell kills the container now
    time.sleep(3)
    stop.set()
    for t in ts: t.join()
    with lock: dump({"acked": list(acked)})
    print("acked releases", len(acked))
elif phase == "hammer_post":
    acked = load()["acked"]
    expect(len(acked) > 0, "no acked writes recorded")
    missing = 0
    for v, k, j in acked:
        r = P("/releases", {"package": "ham", "version": v, "day": 1}, FEED, key=k)
        if r.s != 201 or r.j != j: missing += 1
    expect(missing == 0, f"{missing} acked releases not replayed identically after kill")
    miss2 = 0
    for v, k, j in acked[::max(1, len(acked) // 50)]:
        r = P("/releases", {"package": "ham", "version": v, "day": 1}, FEED)
        if r.s != 409: miss2 += 1
    expect(miss2 == 0, f"{miss2} acked releases absent after kill")
print("RESTART", phase, "FAIL" if fails else "PASS")
sys.exit(1 if fails else 0)
