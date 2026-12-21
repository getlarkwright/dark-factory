"""Full-volume quarter spread over 180 days, then reads of the past. Usage: python -I s3_scale.py BASE STATE.json pre|post
pre : build the quarter day by day (releases with requires, advisories, scans, changes, daily plans), time as_of reads on many days, save a hash of each read
post: after kill -9 the same reads give the same answers, each under 1 s"""
import sys, os, json, time, random, hashlib, concurrent.futures as cf
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib
s1lib.BASE = sys.argv[1]
from s1lib import *
phase, sf = sys.argv[3], sys.argv[2]
DAYS = 180; SAMPLE = [0, 1, 7, 30, 60, 90, 120, 150, 178, 179]
slow = []
def timed(label, r):
    if r.dt > 1.0: slow.append((label, round(r.dt, 2)))
    return r
def reads():
    out = {}
    for d in SAMPLE:
        for name, path, tok in (("exp", f"/exposures?as_of={d}&limit=500", OPS), ("expteam", f"/exposures?as_of={d}&limit=500", "tt3"), ("sum", f"/summary?as_of={d}", OPS), ("dep", f"/deployments/dep005?as_of={d}", OPS), ("dep2", f"/deployments/dep150?as_of={d}", OPS)):
            r = timed(f"{path}", G(path, tok)); st(r, 200); out[f"{name}{d}"] = hashlib.sha256(r.t.encode()).hexdigest()[:16]
        # a deep page of the past
        r = G(f"/exposures?as_of={d}&limit=500", OPS)
        if r.j and r.j["has_more"]:
            last = r.j["exposures"][-1]; after = f'{last["deployment_id"]}/{last["advisory_id"]}'
            for _ in range(3):
                r2 = timed("deep", G(f"/exposures?as_of={d}&limit=500&after={after}", OPS)); st(r2, 200); out[f"deep{d}_{after}"] = hashlib.sha256(r2.t.encode()).hexdigest()[:16]
                if not r2.j["has_more"]: break
                last = r2.j["exposures"][-1]; after = f'{last["deployment_id"]}/{last["advisory_id"]}'
    return out
if phase == "pre":
    rnd = random.Random(5)
    teams = [{"team_id": f"t{i}", "token": f"tt{i}"} for i in range(20)]
    deps = [{"deployment_id": f"dep{i:03d}", "team_id": f"t{i % 20}", "criticality": 1 + i % 5, "windows": sorted(rnd.sample(range(7), 3))} for i in range(300)]
    st(call("POST", "/_test/reset", body={"teams": teams, "deployments": deps, "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}), 204)
    pk = [f"pkg{i:03d}" for i in range(100)]; vers = [f"1.{m}.{p}" for m in range(5) for p in range(6)]
    relq = [(p, v) for p in pk for v in vers]; rnd.shuffle(relq)
    released = {}; nadv = 0; plan_ups = 0; t0 = time.time()
    for day in range(DAYS):
        for p, v in relq[day * 17:(day + 1) * 17]:
            others = rnd.sample([q for q in pk if q != p], rnd.randint(0, 3))
            req = [{"package": q, "range": {"introduced": rnd.choice([None, vers[0]]), "fixed": rnd.choice([None, vers[29]])}} for q in others]
            r = P("/releases", {"package": p, "version": v, "day": day, "requires": req}, FEED); st(r, 201); released.setdefault(p, []).append(v)
        for _ in range(3):
            if not released: break
            p = rnd.choice(list(released)); a, b = sorted(rnd.sample(range(30), 2)); nadv += 1
            st(P("/advisories", {"advisory_id": f"ADV{nadv:04d}", "package": p, "ranges": [rng(vers[a], vers[b])], "severity": rnd.randint(0, 100), "likelihood": rnd.randint(0, 1000), "day": day}, FEED), 201)
        if day == 0: P("/releases", {"package": "tick", "version": "1.0.0", "day": 0, "requires": []}, FEED)
        for dd in rnd.sample(deps, 50):
            have = [(p, v) for p in released for v in released[p]]
            sel = rnd.sample(list(released), min(30, len(released)))
            r = P(f"/deployments/{dd['deployment_id']}/scans", {"day": day, "packages": [{"package": p, "version": rnd.choice(released[p])} for p in sel]}, SCAN); st(r, 200)
        for dd in rnd.sample(deps, 3): st(P(f"/deployments/{dd['deployment_id']}/changes", {"day": day, "criticality": rnd.randint(1, 5)}, OPS), 200)
        r = timed("plan", P("/plans", {"day": day, "slots": 100}, OPS)); st(r, 201); plan_ups += len(r.j["plan"]["upgrades"])
        if day % 30 == 29: print("day", day, "elapsed", round(time.time() - t0), "s plan upgrades so far", plan_ups, flush=True)
    s = summary(); print("summary", s)
    ts = time.time(); out = reads(); print("as_of reads", len(out), round(time.time() - ts, 1), "s")
    json.dump({"reads": out, "summary": s, "slow": slow}, open(sf, "w"))
    print("SLOW (>1 s):", slow); sys.exit(1 if slow else 0)
else:
    want = json.load(open(sf)); out = reads()
    bad = [k for k in want["reads"] if out.get(k) != want["reads"][k]]
    print("post-restart reads differ:", bad[:5]); print("SLOW (>1 s):", slow)
    ok(not bad and summary() == want["summary"] and not slow, "state differs after kill -9")
    print("S3SCALE POST", "PASS" if not bad and not slow else "FAIL"); sys.exit(0 if not bad and not slow else 1)
