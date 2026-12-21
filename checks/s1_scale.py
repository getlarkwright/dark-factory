"""Scale + timing at the spec's data volume. Usage: python -I s1_scale.py BASE OUT.json"""
import sys, os, json, time, random, concurrent.futures as cf
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib
s1lib.BASE = sys.argv[1]
from s1lib import *
T = {}
def tm(name, f):
    t0 = time.time(); r = f(); T[name] = round(time.time() - t0, 2); return r
rnd = random.Random(7)
teams = [{"team_id": f"t{i}", "token": f"tt{i}"} for i in range(20)]
deps = [{"deployment_id": f"dep{i:03d}", "team_id": f"t{i % 20}", "criticality": 1 + i % 5, "windows": sorted(rnd.sample(range(7), 3))} for i in range(300)]
st(call("POST", "/_test/reset", body={"teams": teams, "deployments": deps, "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}), 204)
pk = [f"pkg{i:03d}" for i in range(100)]
vers = [f"1.{m}.{p}" for m in range(5) for p in range(6)]   # 30 versions
def relone(a):
    p, v = a
    st(P("/releases", {"package": p, "version": v, "day": 0}, FEED), 201)
tm("3000 releases (16 threads)", lambda: list(cf.ThreadPoolExecutor(16).map(relone, [(p, v) for p in pk for v in vers])))
def advone(i):
    p = rnd2.choice(pk); a, b = sorted(rnd2.sample(range(30), 2))
    st(P("/advisories", {"advisory_id": f"ADV{i:04d}", "package": p, "ranges": [rng(vers[a], vers[b]), rng(vers[b + 0] if False else None, vers[0])][:1 if i % 2 else 2] if False else [rng(vers[a], vers[b])], "severity": rnd2.randint(0, 100), "likelihood": rnd2.randint(0, 1000), "day": 0}, FEED), 201)
rnd2 = random.Random(9)
tm("600 advisories", lambda: [advone(i) for i in range(600)])
def scanone(d):
    sel = rnd.sample(pk, 30)
    r = P(f"/deployments/{d['deployment_id']}/scans", {"day": 1, "packages": [{"package": p, "version": rnd.choice(vers[:15])} for p in sel]}, SCAN)
    st(r, 200); return r.dt
dts = tm("300 scans x 30 packages", lambda: list(cf.ThreadPoolExecutor(8).map(scanone, deps)))
print("slowest scan", max(dts))
s = tm("summary", summary); print("summary", s)
tm("exposures page 500", lambda: st(exposures(limit=500), 200))
tm("exposures team", lambda: st(exposures("tt3", limit=500), 200))
tm("exposures walk all", lambda: allexp())
r = tm("plan slots=1000", lambda: P("/plans", {"day": 7, "slots": 1000}, OPS)); st(r, 201); print("plan upgrades", len(r.j["plan"]["upgrades"]), "dt", r.dt)
# sequential per-op latency (no concurrency) at full volume
def seq(name, f, n=10):
    ds = sorted(f().dt for _ in range(n)); print(f"seq {name}: median {ds[n//2]*1000:.0f} ms max {ds[-1]*1000:.0f} ms")
seq("GET /summary", lambda: G("/summary"))
seq("GET /exposures?limit=500", lambda: exposures(limit=500))
seq("GET /exposures (team)", lambda: exposures("tt3"))
seq("GET /deployments/dep005", lambda: G("/deployments/dep005"))
_i = iter(range(1000))
seq("POST /releases", lambda: P("/releases", {"package": "pkg001", "version": f"8.{next(_i)}.0", "day": 1}, FEED))
seq("POST /deployments/x/scans (30 pkgs)", lambda: P("/deployments/dep001/scans", {"day": 1, "packages": [{"package": p, "version": "1.0.0"} for p in pk[:30]]}, SCAN))
# 50 in flight mix
def mix(i):
    k = i % 5
    if k == 0: return G("/summary")
    if k == 1: return exposures(limit=500)
    if k == 2: return exposures(f"tt{i % 20}", limit=100)
    if k == 3: return G(f"/deployments/dep{i % 300:03d}")
    return P("/releases", {"package": f"pkg{i % 100:03d}", "version": f"9.{i}.0", "day": 1}, FEED)
t0 = time.time(); rs = list(cf.ThreadPoolExecutor(50).map(mix, range(400))); T["400 mixed reqs, 50 threads"] = round(time.time() - t0, 2)
print("mixed max dt", max(r.dt for r in rs), "non2xx", [r.s for r in rs if r.s >= 300][:5])
ex = tm("export", lambda: call("GET", "/_test/export")); st(ex, 200); print("export bytes", len(ex.t))
before = (summary(), allexp())
tm("import", lambda: st(call("POST", "/_test/import", raw=ex.t), 204))
ok((summary(), allexp()) == before, "state differs after import at scale")
# 60 days of daily plans
t0 = time.time(); mx = 0
for d in range(8, 188):
    r = P("/plans", {"day": d, "slots": 100}, OPS); st(r, 201); mx = max(mx, r.dt)
    for u in r.j["plan"]["upgrades"][:20]:
        pass
T["180 daily plans (slots 100)"] = round(time.time() - t0, 2); print("slowest plan", mx)
import hashlib
_pd = [P("/plans", {"day": d, "slots": 1}, OPS).code for d in (8, 100, 187)]   # refusals are remembered too: do them before the export
_ex = call("GET", "/_test/export").t
json.dump({"summary": summary(), "exp": hashlib.md5(json.dumps(allexp()).encode()).hexdigest(), "export": hashlib.md5(_ex.encode()).hexdigest(),
           "plan_dup": _pd}, open(sys.argv[2] + ".state", "w"))
print(json.dumps(T)); print("slow >1s:", SLOW[:10])
json.dump({"timings": T, "slow": SLOW}, open(sys.argv[2], "w"))
sys.exit(1 if SLOW else 0)
