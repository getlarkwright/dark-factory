"""World_2 loss of the STAGE-2 STARTING POLICY, written from the spec text (stage-2 "A starting
policy" + stage-1 §14), not from the builder's bench script.  The service under test is used only
for everything but /plans (scans, exposures); plans are computed here and held to rules 3 and 4
by the simulator's own checks.   usage: loss_base2.py BASE [seeds...]"""
import sys, time
sys.path.insert(0, "/home/larkwright/df/starfield-buildathon-2026/challenges/exposure/test")
sys.path.insert(0, "/home/larkwright/df/starfield-buildathon-2026")
import world_2 as w

class BaseWorld(w.World):
    def send(self, path, token, body, *expected):
        if path != "/plans":
            return super().send(path, token, body, *expected)
        day, slots = body["day"], body["slots"]
        ranked = []
        for d, a, e in self.pairs():
            if not self.windowed(d):
                continue
            cl = self.closers(a, e)          # released, not yanked, newer than running, outside every range
            if not cl:
                continue
            adv = self.advisories[a]
            due = self.due(a, e["opened_day"], day)
            wt = self.risk(day, [(d, a, due)])
            ranked.append((-wt, d, a, e, cl))
        ranked.sort(key=lambda r: (r[0], r[1], r[2]))
        ups, have = [], set()
        for _, d, a, e, cl in ranked:
            key = e["package"]
            if (d, key) in have:
                continue
            cl = sorted(cl, key=lambda v: w.order(key.split("/")[0], v))   # oldest first
            for v in cl:
                cand = {"deployment_id": d, **self.named(key), "version": v}
                if self.cost(ups + [cand]) <= slots:
                    ups.append(cand); have.add((d, key)); break
        return {"plan": {"day": day, "slots": slots, "upgrades": ups}}

base = sys.argv[1]; seeds = [int(x) for x in sys.argv[2:]] or [1, 2, 3]; tot = 0
for seed in seeds:
    q = w.make_quarter(seed)
    h = w.Http(base)
    t0 = time.time()
    res = BaseWorld(q, h, stage=2).play()
    print("baseline seed", seed, "loss", res.loss, "days", res.days, f"{time.time()-t0:.0f}s", flush=True)
    tot += res.loss
print("BASELINE TOTAL", tot)
