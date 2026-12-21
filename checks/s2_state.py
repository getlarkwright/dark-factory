"""Stage-2 state durability + export/import round trip (ecosystems, yanks, freezes, replays).
Usage: python -I s2_state.py BASE STATEFILE pre | post"""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib
s1lib.BASE = sys.argv[1]
from s2_checks import *
phase, sf = sys.argv[3], sys.argv[2]
fails = []
def expect(c, m):
    if not c: fails.append(m); print("FAIL", m, flush=True)
def snap():
    return {"summary": summary(), "exp": allexp(), "deps": {d: G(f"/deployments/{d}").j for d in ("d1", "d2", "d3")},
            "advs": {a: G(f"/advisories/{a}").j for a in ("H1", "W1", "C1", "P1")}}
LOG = [
    ("/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1}, FEED, "k01"),
    ("/releases", {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 1}, FEED, "k02"),
    ("/releases", {"ecosystem": "heron", "package": "libz", "version": "2.2.0", "day": 1}, FEED, "k03"),
    ("/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 1}, FEED, "k04"),        # already_released (same version)
    ("/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1}, FEED, "k05"),
    ("/releases", {"ecosystem": "wren", "package": "libz", "version": "1.1.0+b", "day": 1}, FEED, "k06"),
    ("/releases", {"ecosystem": "crane", "package": "libz", "version": "1.01", "day": 1}, FEED, "k07"),
    ("/releases", {"ecosystem": "crane", "package": "libz", "version": "1.2", "day": 1}, FEED, "k08"),
    ("/releases", {"package": "libz", "version": "1.0.0", "day": 1}, FEED, "k09"),
    ("/releases", {"package": "libz", "version": "1.1.0", "day": 1}, FEED, "k10"),
    ("/releases", {"ecosystem": "npm", "package": "libz", "version": "1.0.0", "day": 1}, FEED, "k11"),         # 422
    ("/advisories", {"advisory_id": "H1", "ecosystem": "heron", "package": "libz", "ranges": [rng("2.0", "2.2")], "severity": 80, "likelihood": 100, "day": 2}, FEED, "k12"),
    ("/advisories", {"advisory_id": "W1", "ecosystem": "wren", "package": "libz", "ranges": [rng(None, "1.1.0")], "severity": 60, "likelihood": 100, "day": 2}, FEED, "k13"),
    ("/advisories", {"advisory_id": "C1", "ecosystem": "crane", "package": "libz", "ranges": [rng(None, "1.2")], "severity": 70, "likelihood": 100, "day": 2}, FEED, "k14"),
    ("/advisories", {"advisory_id": "P1", "package": "libz", "ranges": [rng(None, "1.1.0")], "severity": 50, "likelihood": 100, "day": 2}, FEED, "k15"),
    ("/deployments/d3/scans", {"day": 3, "packages": [{"ecosystem": "crane", "package": "libz", "version": "1.1"}, {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
                                                      {"package": "libz", "version": "1.0.0"}, {"ecosystem": "wren", "package": "libz", "version": "1.0.0+z"}]}, SCAN, "k16"),
    ("/deployments/d1/scans", {"day": 3, "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0"}, {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}, SCAN, "k17"),
    ("/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.2", "day": 4}, FEED, "k18"),            # names 2.2.0
    ("/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.2.0", "day": 4}, FEED, "k19"),          # already_yanked
    ("/yanks", {"ecosystem": "crane", "package": "libz", "version": "9.9", "day": 4}, FEED, "k20"),           # unknown_release
    ("/freezes", {"deployment_id": "d3", "from": 5, "until": 6, "day": 4}, OPS, "k21"),
    ("/freezes", {"deployment_id": "d3", "from": 6, "until": 8, "day": 4}, T2, "k22"),                        # overlapping, by its team
    ("/freezes", {"deployment_id": "d3", "from": 5, "until": 9, "day": 4}, T1, "k23"),                        # 404: not t1's
    ("/freezes", {"deployment_id": "d1", "from": 10, "until": 10, "day": 4}, T1, "k24"),
    ("/plans", {"day": 4, "slots": 3}, OPS, "k25"),
    ("/freezes", {"deployment_id": "d1", "from": 14, "until": 14, "day": 3}, OPS, "k26"),                     # stale_time
]
ROLE = {FEED: "feed", SCAN: "scan", OPS: "ops", T1: "t1", T2: "t2"}
TOK = {"feed": FEED, "scan": SCAN, "ops": OPS, "t1": T1, "t2": T2}
if phase == "pre":
    setup(extra_deps=many(1))
    saved = {"log": []}
    for path, body, tok, key in LOG:
        r = P(path, body, tok, key=key)
        saved["log"].append({"path": path, "body": body, "role": ROLE[tok], "key": key, "status": r.s, "raw": r.t})
    sts = [e["status"] for e in saved["log"]]
    expect(sts == [201, 201, 201, 409, 201, 201, 201, 201, 201, 201, 422, 201, 201, 201, 201, 200, 200, 200, 409, 409, 201, 201, 404, 201, 201, 409], f"pre statuses {sts}")
    saved["snap"] = snap()
    saved["export"] = call("GET", "/_test/export").t
    json.dump(saved, open(sf, "w")); print("pre recorded", sts)
else:
    saved = json.load(open(sf))
    def verify(tag):
        expect(snap() == saved["snap"], f"{tag}: state differs")
        # (behaviour first, replays last: a replay of an entry the restore lost would re-execute it and hide the loss) yank survives: still already_yanked, the yank names the release as released
        st(P("/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.2.0", "day": 4}, FEED, key=f"n-{tag}"), 409, "already_yanked")
        # freezes survive: d3 is frozen 5..8 whatever its windows; d1 on 12; a plan never uses the yanked heron 2.2.0
        res = {}
        for d in (5, 6, 7, 8, 9, 10, 11, 12, 13):
            r = P("/plans", {"day": d, "slots": 50}, OPS, key=f"pl-{tag}-{d}"); st(r, 201)
            res[d] = sorted((u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in r.j["plan"]["upgrades"])
        for d in (5, 6, 7, 8): expect(not any(u[0] == "d3" for u in res[d]), f"{tag}: d3 upgraded on frozen day {d}: {res[d]}")
        expect(any(u[0] == "d3" for u in res[9]) or any(u[0] == "d3" for u in res[10]), f"{tag}: d3 never planned after the freezes: {res}")
        expect(any(u[0] == "d1" for u in res[7]), f"{tag}: d1 (window day 7, not frozen) was not planned: {res[7]}")
        expect(not any(u[0] == "d1" for u in res[10]), f"{tag}: d1 upgraded on its frozen day 10 (team freeze): {res[10]}")
        expect(not any(u[2:] == ("libz", "2.2.0") and u[1] == "heron" for d in res for u in res[d]), f"{tag}: yanked release planned")
        bad = []
        for e in saved["log"]:
            rr = call("POST", e["path"], body=e["body"], tok=TOK[e["role"]], key=e["key"])
            if rr.s != e["status"] or rr.t != e["raw"]: bad.append((e["key"], e["status"], rr.s, e["raw"][:90], rr.t[:90]))
        expect(not bad, f"{tag}: replays differ {bad[:3]}")
        return res
    try:
        r1 = verify("restart" if phase == "post" else phase)
    except Exception as exc:          # a failed st()/eq() inside verify is a failure of the state check
        expect(False, f"restart: {type(exc).__name__}: {str(exc)[:300]}"); print("STATE", phase, "FAIL"); sys.exit(1)
    # round trip of a stage-2 export (taken before the kill) into a reset service
    doc = saved["export"]
    setup(); expect(call("POST", "/_test/import", raw=doc).s == 204, "import of a stage-2 export")
    try:
        r2 = verify("imported")
    except Exception as exc:
        expect(False, f"imported: {type(exc).__name__}: {str(exc)[:300]}"); print("STATE", phase, "FAIL"); sys.exit(1)
    expect(r1 == r2, f"plans differ after import: {r1} vs {r2}")
    # and a second-generation export of the imported state imports again
    ex = call("GET", "/_test/export"); st(ex, 200); before = {"s": summary(), "e": allexp()}
    setup(); expect(call("POST", "/_test/import", raw=ex.t).s == 204, "re-import"); expect({"s": summary(), "e": allexp()} == before, "second round trip")
print("STATE", phase, "FAIL" if fails else "PASS"); sys.exit(1 if fails else 0)
