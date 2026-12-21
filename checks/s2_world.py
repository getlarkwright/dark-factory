"""Stage 2 oracle replay: random worlds across the four ecosystems with yanks, freezes, shared slots."""
import random
from s1lib import *
import s2_versions as V
from s2_checks import REG, check, E, rel2, adv2, scan2, plan2, yank, freeze, slots_used, ECOS


class Oracle:
    def __init__(s, c):
        s.deps = {d["deployment_id"]: dict(d, pk={}, frozen=[]) for d in c["deployments"]}   # pk: (eco,pkg) -> scan text
        s.rels = {}        # (eco,pkg) -> [texts]
        s.yanked = set()   # (eco,pkg,text)
        s.advs = {}
        s.open = {}
        s.cur = 0

    def rtext(s, eco, pkg, v):
        for t in s.rels.get((eco, pkg), ()):
            if V.cmp(eco, t, v) == 0: return t
        return None

    def inrange(s, eco, v, ranges):
        k = V.key(eco, v)
        return any((r["introduced"] is None or k >= V.key(eco, r["introduced"])) and (r["fixed"] is None or k < V.key(eco, r["fixed"])) for r in ranges)

    def holds(s, dep, a):
        v = s.deps[dep]["pk"].get((a["ecosystem"], a["package"]))
        return v is not None and s.inrange(a["ecosystem"], v, a["ranges"])

    def sync(s, day):
        s.cur = day
        for dep in s.deps:
            for aid, a in s.advs.items():
                h, o = s.holds(dep, a), (dep, aid) in s.open
                if h and not o: s.open[(dep, aid)] = day
                elif o and not h: del s.open[(dep, aid)]

    @staticmethod
    def fixby(sev, od): return od + (7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180)

    def expo(s):
        out = []
        for (dep, aid), od in sorted(s.open.items()):
            a = s.advs[aid]; fb = s.fixby(a["severity"], od)
            out.append({"deployment_id": dep, "advisory_id": aid, "ecosystem": a["ecosystem"], "package": a["package"],
                        "version": s.deps[dep]["pk"][(a["ecosystem"], a["package"])], "opened_day": od, "fix_by": fb,
                        "exploited": a["exploited_day"] is not None, "overdue": s.cur > fb})
        return out

    def summary(s):
        e = s.expo(); risk = 0
        for x in e:
            a = s.advs[x["advisory_id"]]
            risk += s.deps[x["deployment_id"]]["criticality"] * a["severity"] * (10 if a["exploited_day"] is not None and a["exploited_day"] <= s.cur else 1) * (5 if s.cur > x["fix_by"] else 1)
        return {"day": s.cur, "open_exposures": len(e), "overdue": sum(x["overdue"] for x in e), "exploited_open": sum(x["exploited"] for x in e), "risk": risk}

    def frozen(s, dep, day): return any(f <= day <= u for f, u in s.deps[dep]["frozen"])

    def allowed_targets(s, dep, eco, pkg, day):
        cur = s.deps[dep]["pk"][(eco, pkg)]
        return [t for t in s.rels.get((eco, pkg), ()) if (eco, pkg, t) not in s.yanked and V.cmp(eco, t, cur) > 0]

    def closes(s, dep, eco, pkg, t):
        return any(a["ecosystem"] == eco and a["package"] == pkg and (dep, aid) in s.open and not s.inrange(eco, t, a["ranges"]) for aid, a in s.advs.items())

    def validate(s, day, slots, ups):
        seen = set()
        for u in ups:
            dep, eco, pkg, t = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
            ok(dep in s.deps and eco in ECOS, f"bad upgrade {u}")
            ok(day % 7 in s.deps[dep]["windows"], f"{u} outside windows on {day}")
            ok(not s.frozen(dep, day), f"{u} on a frozen day {day}")
            ok((eco, pkg) in s.deps[dep]["pk"], f"{u} not running")
            ok(t in s.rels.get((eco, pkg), ()), f"{u} not a release as released")
            ok((eco, pkg, t) not in s.yanked, f"{u} yanked")
            ok(V.cmp(eco, t, s.deps[dep]["pk"][(eco, pkg)]) > 0, f"{u} not newer")
            ok((dep, eco, pkg) not in seen, f"two upgrades {u}"); seen.add((dep, eco, pkg))
        used = slots_used(ups)
        ok(used <= slots, f"slots used {used} > {slots}")
        if used < slots:
            for dep, d in s.deps.items():
                if day % 7 not in d["windows"] or s.frozen(dep, day): continue
                for (eco, pkg) in d["pk"]:
                    if (dep, eco, pkg) in seen: continue
                    for t in s.allowed_targets(dep, eco, pkg, day):
                        if s.closes(dep, eco, pkg, t):
                            raise CheckFail(f"plan short (used {used} < {slots}) but {dep} {eco} {pkg} -> {t} would close an exposure (day {day})")


POOL = {e: [v for v in V.CHAINS[e]] for e in ECOS}


def variants(eco, v):
    for g in V.SAME.get(eco, ()):
        if v in g: return g
    return [v]


def run_world(seed, days=12):
    rnd = random.Random(seed)
    deps = [{"deployment_id": f"dep{i:02d}", "team_id": "t1" if i % 2 else "t2", "criticality": rnd.randint(1, 5),
             "windows": sorted(rnd.sample(range(7), rnd.randint(1, 5)))} for i in range(14)]
    c = cfg(deps=deps); st(call("POST", "/_test/reset", body=c), 204)
    o = Oracle(c)
    pkgs = [(e, f"pk{i}") for e in ECOS for i in range(2)]
    unreleased = {p: list(POOL[p[0]]) for p in pkgs}
    for p in pkgs: o.rels[p] = []
    def release(p, t, d):
        rel2(p[0], p[1], t, d); o.rels[p].append(t)
    def push(dep, d):
        entries = [(e, pk, t) for (e, pk), t in o.deps[dep]["pk"].items()]
        scan2(dep, entries, d); o.sync(d)
    for p in pkgs:
        for t in rnd.sample(unreleased[p], 4): release(p, t, 0); unreleased[p].remove(t)
    o.sync(0)
    for dep in o.deps:
        o.deps[dep]["pk"] = {p: rnd.choice(o.rels[p]) for p in rnd.sample(pkgs, rnd.randint(0, 5))}
        push(dep, 0)
    na = 0
    for day in range(1, days + 1):
        for _ in range(rnd.randint(0, 3)):
            p = rnd.choice(pkgs); na += 1; aid = f"ADV{na:03d}"; eco = p[0]
            a, b = sorted(rnd.sample(POOL[eco], 2), key=lambda t: V.key(eco, t))
            rs = rng(rnd.choice([a, None]), b) if rnd.random() < 0.8 else rng(a, None)
            sev = rnd.choice([0, 20, 40, 69, 70, 89, 90, 100, rnd.randint(0, 100)])
            adv2(aid, eco, p[1], [rs], sev, rnd.randint(0, 1000), day)
            o.advs[aid] = {"ecosystem": eco, "package": p[1], "ranges": [rs], "severity": sev, "exploited_day": None}; o.sync(day)
        pend = [k for k, a in o.advs.items() if a["exploited_day"] is None]
        if pend and rnd.random() < 0.4:
            aid = rnd.choice(pend); st(P(f"/advisories/{aid}/exploited", {"day": day}, FEED), 200); o.advs[aid]["exploited_day"] = day; o.sync(day)
        if rnd.random() < 0.7:
            p = rnd.choice(pkgs)
            if unreleased[p]:
                t = rnd.choice(unreleased[p]); unreleased[p].remove(t); release(p, t, day); o.sync(day)
        if rnd.random() < 0.4:
            p = rnd.choice(pkgs)
            cands = [t for t in o.rels[p] if (p[0], p[1], t) not in o.yanked]
            if len(cands) > 1:
                t = rnd.choice(cands); eq_t = rnd.choice(variants(p[0], t))
                r = yank(p[0], p[1], eq_t, day); eq(r.j["yank"]["version"], t); o.yanked.add((p[0], p[1], t)); o.sync(day)
        if rnd.random() < 0.5:
            dep = rnd.choice(list(o.deps)); p = rnd.choice(pkgs)
            t = rnd.choice(o.rels[p]); o.deps[dep]["pk"][p] = rnd.choice(variants(p[0], t)); push(dep, day)
        if rnd.random() < 0.4:
            dep = rnd.choice(list(o.deps)); body = {"day": day}
            if rnd.random() < 0.6: body["criticality"] = rnd.randint(1, 5)
            if rnd.random() < 0.6 or len(body) == 1: body["windows"] = sorted(rnd.sample(range(7), rnd.randint(1, 5)))
            st(P(f"/deployments/{dep}/changes", body, OPS), 200); o.deps[dep].update({k: v for k, v in body.items() if k != "day"}); o.sync(day)
        if rnd.random() < 0.5:
            dep = rnd.choice(list(o.deps)); f = day + rnd.randint(0, 3); u = f + rnd.randint(0, 3)
            tok = OPS if rnd.random() < 0.5 else (T1 if o.deps[dep]["team_id"] == "t1" else T2)
            freeze(dep, f, u, day, tok=tok); o.deps[dep]["frozen"].append((f, u)); o.sync(day)
        eq(allexp(), o.expo(), f"seed {seed} day {day} exposures before plan")
        eq(summary(), o.summary(), f"seed {seed} day {day} summary")
        slots = rnd.choice([0, 1, 2, 3, 4, 6, 1000])
        ups = plan2(day, slots)
        o.validate(day, slots, ups)
        eq(allexp(), o.expo(), f"seed {seed} day {day} plan changed exposures")
        for u in ups: o.deps[u["deployment_id"]]["pk"][(u["ecosystem"], u["package"])] = u["version"]
        for dep in {u["deployment_id"] for u in ups}: push(dep, day)
        eq(allexp(), o.expo(), f"seed {seed} day {day} after carrying out"); eq(summary(), o.summary(), f"seed {seed} day {day} summary after")


for _s in (1, 2, 3, 4, 5):
    check(f"world.random_{_s}", "Stage 2 oracle replay: exposures, summary, §1 rules 3-4 with shared slots, yanks and freezes, versions as written")((lambda sd: (lambda: run_world(sd)))(_s))
