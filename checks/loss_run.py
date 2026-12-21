import sys, time
sys.path.insert(0, "/home/larkwright/df/starfield-buildathon-2026/challenges/exposure/test")
sys.path.insert(0, "/home/larkwright/df/starfield-buildathon-2026")
import world_1 as w
base = sys.argv[1]; tot = 0
for seed in (1, 2, 3):
    q = w.make_quarter(seed)
    h = w.Http(base)
    t0 = time.time()
    res = w.World(q, h).play()
    print("seed", seed, "loss", res.loss, "days", res.days, f"{time.time()-t0:.0f}s", flush=True)
    tot += res.loss
print("TOTAL", tot)
