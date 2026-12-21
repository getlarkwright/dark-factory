"""World_3 quarters. usage: loss_run3.py MODE BASE PROFILE SEEDS...   MODE: svc (the service plans) | base (stage-3 starting policy, written here from the spec text) | audit (svc plans, then every day's as_of reads are audited)
The baseline's plans are held to rules 3 and 4 by the simulator exactly as the service's are."""
import sys, time
sys.path.insert(0, "/home/larkwright/df/starfield-buildathon-2026/challenges/exposure/test")
sys.path.insert(0, "/home/larkwright/df/starfield-buildathon-2026")
import world_3 as w

class Base3(w.World):
    """§14 with the stage-3 change: walk the ranked list adding an upgrade only where rule 3 lets it join the plan (oldest allowed version that closes);
    after a walk that added something walk again; after a walk that added nothing take the first listed exposure that a set of one deployment's
    upgrades, allowed together, would close, add a set with the fewest upgrades, and walk again; stop when there is none."""
    def send(self, path, token, body, *expected):
        if path != "/plans":
            return super().send(path, token, body, *expected)
        day, slots = body["day"], body["slots"]
        ranked = []
        for d, a, e in self.pairs():
            if not self.windowed(d): continue
            cl = self.closers(a, e)
            if not cl: continue
            ranked.append((-self.risk(day, [(d, a, self.due(a, e["opened_day"], day))]), d, a, e))
        ranked.sort(key=lambda r: (r[0], r[1], r[2]))
        plan, have = [], set()
        def fits(extra):
            return self.cost(plan + extra) <= slots and self.broken(extra[0]["deployment_id"], plan + extra) is None
        def walk():
            added = False
            for _, d, a, e in ranked:
                key = e["package"]
                if (d, key) in have: continue
                for v in sorted(self.closers(a, e), key=lambda v: w.order(key.split("/")[0], v)):
                    cand = {"deployment_id": d, **self.named(key), "version": v}
                    if fits([cand]):
                        plan.append(cand); have.add((d, key)); added = True; break
            return added
        def fewest(d, a, e):
            key = e["package"]; running = self.reported[d] or {}
            targets = sorted(self.closers(a, e), key=lambda v: w.order(key.split("/")[0], v))
            level = [{key: v} for v in targets]; seen = set(); budget = 4000
            for _depth in range(8):
                nxt = []
                for chosen in level:
                    fz = frozenset(chosen.items())
                    if fz in seen: continue
                    seen.add(fz)
                    budget -= 1
                    if budget < 0: return None
                    extra = [{"deployment_id": d, **self.named(k), "version": v} for k, v in chosen.items()]
                    if self.cost(plan + extra) > slots: continue
                    problem = self.broken(d, plan + extra)
                    if problem is None: return extra
                    holder, _, dep, wanted, _ = problem
                    def newer(pk): return [v for v in self.targets(pk) if (d, pk) not in have and pk in running and self.older(pk, running[pk], v)]
                    opts = [(dep, v) for v in newer(dep) if dep not in chosen and w.holds(dep.split("/")[0], v, wanted)]
                    opts += [(holder, v) for v in newer(holder) if holder not in chosen]
                    nxt += [{**chosen, p: v} for p, v in opts]
                level = nxt
                if not level: return None
            return None
        while True:
            while walk(): pass
            if self.cost(plan) >= slots: break
            added = False
            for _, d, a, e in ranked:
                if (d, e["package"]) in have: continue
                s = fewest(d, a, e)
                if s:
                    for u in s: plan.append(u); have.add((u["deployment_id"], self.key_of(u)))
                    added = True; break
            if not added: break
        return {"plan": {"day": day, "slots": slots, "upgrades": plan}}

mode, base, profile = sys.argv[1], sys.argv[2], sys.argv[3]
seeds = [int(x) for x in sys.argv[4:]] or [1, 2, 3]; tot = 0
for seed in seeds:
    q = w.make_quarter(seed, profile=profile)
    h = w.Http(base)
    t0 = time.time()
    world = (Base3 if mode.startswith("base") else w.World)(q, h)
    res = world.play()
    t1 = time.time()
    extra = ""
    if mode.endswith("audit"):
        w.audit(world, days="all"); extra = f" audit-all-days-ok {time.time()-t1:.0f}s"
    print(mode, profile, "seed", seed, "loss", res.loss, "days", res.days, f"{t1-t0:.0f}s{extra}", flush=True)
    tot += res.loss
print(mode.upper(), profile, "TOTAL", tot)
