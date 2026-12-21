"""Stage-2 export -> stage-3 import.  Usage: python -I s3_import.py gen S2BASE OUTD | check S3BASE OUTD | floor S3BASE OUTD
gen: records the stage-2 world of s2_state.py (ecosystems, yanks, freezes, replays) on a stage-2 service and its export.
check: imports it into stage 3; as_of floor; via; replays byte for byte; the quarter continues.  floor: after a kill -9, the floor is still there."""
import sys, os, json, subprocess
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
mode, base, outd = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(outd, exist_ok=True)
sf = os.path.join(outd, "s2state.json")
if mode == "gen":
    r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "s2_state.py"), base, sf, "pre"], capture_output=True, text=True)
    print(r.stdout.strip()[-300:], r.stderr.strip()[-300:]); sys.exit(r.returncode)
import s1lib
s1lib.BASE = base
from s3_checks import *
saved = json.load(open(sf)); doc = saved["export"]
fails = []
def expect(c, m):
    if not c: fails.append(m); print("FAIL", m, flush=True)
HIGH = 4          # the highest day s2_state.py's world records (plan of day 4; the day-3 freeze is refused as stale)
def floor_checks(tag, hi):
    for d in range(0, HIGH):
        for path in ("/summary", "/exposures", "/deployments/d3"):
            r = G(f"{path}?as_of={d}"); expect(r.s == 422 and r.code == "validation_failed", f"{tag}: {path} as_of={d} below the imported highest day {HIGH} gave {r.s}")
    for d in range(HIGH, hi + 1):
        for path in ("/summary", "/exposures", "/deployments/d3"):
            r = G(f"{path}?as_of={d}"); expect(r.s == 200, f"{tag}: {path} as_of={d} gave {r.s} {r.t[:100]}")
    r = G(f"/summary?as_of={hi + 1}"); expect(r.s == 422, f"{tag}: as_of above the highest day")
if mode == "check":
    setup(); rel3(None, "junk", "1.0.0", day=0)
    r = call("POST", "/_test/import", raw=doc); expect(r.s == 204, f"import of the stage-2 export: {r.s} {r.t[:300]}")
    if r.s == 204:
        floor_checks("fresh import", HIGH)
        live = allexp(); ok(live)
        expect(all(e["via"] == [e["package"]] for e in live), f"imported exposures: every package is top-level: {[e for e in live if e['via'] != [e['package']]][:2]}")
        eq(G(f"/summary?as_of={HIGH}").j, summary()); eq(allexp(as_of=HIGH), live)
        expect({e["ecosystem"] for e in live} >= {"heron", "wren", "crane", "plain"}, "ecosystems kept")
        # replays byte for byte
        bad = []
        for e in saved["log"]:
            tok = {"feed": FEED, "scan": SCAN, "ops": OPS, "t1": T1, "t2": T2}[e["role"]]
            rr = call("POST", e["path"], body=e["body"], tok=tok, key=e["key"])
            if rr.s != e["status"] or rr.t != e["raw"]: bad.append((e["key"], e["status"], rr.s, e["raw"][:80], rr.t[:80]))
        expect(not bad, f"replays differ (first of {len(bad)}): {bad[:3]}")
        # the quarter continues, with requirements; as_of floor stays, as_of can reach the new days
        r = P("/releases", {"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 10, "requires": [rq("other", "1.0", None)]}, FEED); expect(r.s == 201 and r.j["release"]["requires"] == [rq("other", "1.0", None)], f"release with requires after import {r.s} {r.t[:120]}")
        r = P("/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 10, "requires": []}, FEED); expect(r.s == 409 and r.code == "already_released", "imported release known")
        floor_checks("continued", 10)
        expect(G("/deployments/d3?as_of=4").j["deployment"]["last_scan_day"] == 3, "d3 last scan day 3 as of day 4")
        # exposures of the imported state at day 4 are unchanged by what follows
        eq(allexp(as_of=HIGH), live, "as_of the import day is stable")
        json.dump({"hi": 10}, open(os.path.join(outd, "floor.json"), "w"))
elif mode == "reimport":
    setup(); expect(call("POST", "/_test/import", raw=doc).s == 204, "reimport")
elif mode == "floor":
    hi = json.load(open(os.path.join(outd, "floor.json")))["hi"]
    floor_checks("after kill -9", hi)
print("IMPORT3", mode, "FAIL" if fails else "PASS"); sys.exit(1 if fails else 0)
