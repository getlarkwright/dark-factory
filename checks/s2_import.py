"""Stage-1 export -> stage-2 import. Usage: python3 -I s2_import.py gen S1BASE OUTDIR | check S2BASE OUTDIR"""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib
mode, base, outd = sys.argv[1], sys.argv[2], sys.argv[3]
s1lib.BASE = base
from s1lib import *
from s1_domain import snapshot
os.makedirs(outd, exist_ok=True)
fails = []
def expect(c, m):
    if not c: fails.append(m); print("FAIL", m, flush=True)
def strip(x):
    if isinstance(x, dict): return {k: strip(v) for k, v in x.items() if not (k == "ecosystem" and v == "plain") and k != "via"}
    if isinstance(x, list): return [strip(v) for v in x]
    return x
ROLE = {FEED: "feed", SCAN: "scan", OPS: "ops"}
if mode == "gen":
    extra = [{"deployment_id": f"e{i:02d}", "team_id": "t1" if i % 2 else "t2", "criticality": 1 + i % 5, "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(6)]
    c = cfg(extra_deps=extra); st(call("POST", "/_test/reset", body=c), 204)
    log = []
    def do(path, body, tok, key):
        r = P(path, body, tok, key=key)
        log.append({"path": path, "body": body, "role": {FEED: "feed", SCAN: "scan", OPS: "ops"}[tok], "key": key, "status": r.s, "raw": r.t}); return r
    do("/releases", {"package": "libz", "version": "1.0.0", "day": 1}, FEED, "k-r1")
    do("/releases", {"package": "libz", "version": "1.2.0", "day": 1}, FEED, "k-r2")
    do("/releases", {"package": "libz", "version": "1.3.0", "day": 1}, FEED, "k-r3")
    do("/releases", {"package": "net", "version": "2.0.0", "day": 1}, FEED, "k-r4")
    do("/releases", {"package": "libz", "version": "1.0.0", "day": 1}, FEED, "k-r5-dup")                              # refusal
    do("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [rng("1.0.0", "1.2.0")], "severity": 75, "likelihood": 120, "day": 2}, FEED, "k-a1")
    do("/advisories", {"advisory_id": "A2", "package": "net", "ranges": [rng(None, None)], "severity": 95, "likelihood": 400, "day": 2}, FEED, "k-a2")
    for d in ["d1", "d3"] + [e["deployment_id"] for e in extra]:
        do(f"/deployments/{d}/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "net", "version": "2.0.0"}]}, SCAN, f"k-s-{d}")
    do("/deployments/d1/scans", {"day": 3, "packages": [{"package": "ghost", "version": "1.0.0"}]}, SCAN, "k-s-refused")   # 409 unknown_release
    do("/advisories/A2/exploited", {"day": 4}, FEED, "k-x2")
    do("/deployments/d2/changes", {"day": 5, "criticality": 4, "windows": [2, 5]}, OPS, "k-c1")
    do("/plans", {"day": 7, "slots": 3}, OPS, "k-p7")
    do("/tokens", {"team_id": "t2", "token": "t2-moved", "day": 8}, OPS, "k-t8")
    do("/tokens", {"role": "feed", "token": "feed-moved", "day": 8}, OPS, "k-t9")
    do("/releases", {"package": "libz", "version": "1.4.0", "day": 9}, "feed-moved" if False else FEED if False else "feed-moved", "k-r6") if False else None
    r = P("/releases", {"package": "libz", "version": "1.4.0", "day": 9}, "feed-moved", key="k-r6")
    log.append({"path": "/releases", "body": {"package": "libz", "version": "1.4.0", "day": 9}, "role": "feed", "key": "k-r6", "status": r.s, "raw": r.t})
    r = P("/releases", {"package": "x", "version": "1.0.0", "day": 2}, "feed-moved", key="k-stale")                     # stale_time refusal
    log.append({"path": "/releases", "body": {"package": "x", "version": "1.0.0", "day": 2}, "role": "feed", "key": "k-stale", "status": r.s, "raw": r.t})
    expect(all(e["status"] in (200, 201, 409) for e in log), "gen: unexpected statuses")
    ex = call("GET", "/_test/export"); st(ex, 200)
    snap = {"summary": G("/summary").j, "exp": allexp(), "deps": {d: G(f"/deployments/{d}").j for d in ("d1", "d2", "d3", "e00")}, "adv": {a: G(f"/advisories/{a}").j for a in ("A1", "A2")}}
    json.dump({"log": log, "snap": snap, "tokens": {"feed": "feed-moved", "scan": SCAN, "ops": OPS}}, open(os.path.join(outd, "s1.json"), "w"))
    open(os.path.join(outd, "s1doc.json"), "w").write(ex.t)
    print("gen done: log", len(log), "export bytes", len(ex.t), "statuses", sorted({e['status'] for e in log}))
else:
    g = json.load(open(os.path.join(outd, "s1.json"))); doc = open(os.path.join(outd, "s1doc.json")).read()
    setup(); rel("junk", "1.0.0", day=0)          # state that the import must replace
    r = call("POST", "/_test/import", raw=doc); expect(r.s == 204, f"import of the stage-1 export: {r.s} {r.t[:200]}")
    if r.s == 204:
        snap = {"summary": G("/summary").j, "exp": strip(allexp()), "deps": {d: strip(G(f"/deployments/{d}").j) for d in ("d1", "d2", "d3", "e00")},
                "adv": {a: strip(G(f"/advisories/{a}").j) for a in ("A1", "A2")}}
        for k in g["snap"]:
            expect(snap[k] == g["snap"][k], f"state after import differs in {k}: {json.dumps(snap[k])[:300]} vs {json.dumps(g['snap'][k])[:300]}")
        ex2 = allexp(); expect(all(e.get("ecosystem") == "plain" for e in ex2) and len(ex2) > 0, "exposures carry ecosystem plain")
        expect(all(p.get("ecosystem") == "plain" for p in G("/deployments/d1").j["deployment"]["packages"]), "deployment packages carry ecosystem plain")
        expect(G("/advisories/A1").j["advisory"].get("ecosystem") == "plain", "advisory carries ecosystem plain")
        # replays: byte for byte
        bad = []
        for e in g["log"]:
            tok = g["tokens"][e["role"]]
            rr = call("POST", e["path"], body=e["body"], tok=tok, key=e["key"])
            if rr.s != e["status"] or rr.t != e["raw"]:
                bad.append((e["key"], e["status"], rr.s, e["raw"][:120], rr.t[:120]))
        expect(not bad, f"replays differ (first of {len(bad)}): {bad[:3]}")
        # the stage-1 plan response in particular
        pl = [e for e in g["log"] if e["key"] == "k-p7"][0]
        expect("ecosystem" not in pl["raw"], "stage-1 plan response unexpectedly has ecosystem (gen side)")
        # highest day survives
        r = P("/releases", {"package": "late", "version": "1.0.0", "day": 8}, "feed-moved"); expect(r.s == 409 and r.code == "stale_time", f"highest day lost: {r.s}")
        # tokens
        expect(G("/deployments/d3", "t2-moved").s == 200 and G("/deployments/d3", T2).s == 401, "token state")
        # the quarter continues: stage-2 features work on the imported state
        r = P("/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 10}, "feed-moved"); expect(r.s == 201 and r.j["release"]["ecosystem"] == "heron", f"new heron release {r.s}")
        r = P("/releases", {"package": "libz", "version": "1.2.0", "day": 10}, "feed-moved"); expect(r.s == 409 and r.code == "already_released", "stage-1 release known")
        r = P("/yanks", {"package": "libz", "version": "1.3.0", "day": 10}, "feed-moved"); expect(r.s == 200 and r.j["yank"]["ecosystem"] == "plain", f"yank of an imported release: {r.s} {r.t[:100]}")
        r = P("/freezes", {"deployment_id": "d1", "from": 11, "until": 12, "day": 10}, OPS); expect(r.s == 201, "freeze")
        r = P("/plans", {"day": 14, "slots": 5}, OPS); expect(r.s == 201 and all(set(u) == {"deployment_id", "ecosystem", "package", "version"} for u in r.j["plan"]["upgrades"]), f"new plan shape {r.t[:200]}")
        r = P("/plans", {"day": 14, "slots": 5}, OPS); expect(r.s == 409 and r.code == "already_planned", "one plan per day")
        r = P("/plans", {"day": 7, "slots": 5}, OPS); expect(r.s == 409, "plan for an imported day")
        ups = [u for u in P("/plans", {"day": 15, "slots": 3}, OPS).j["plan"]["upgrades"]]
        expect(all(u["version"] != "1.3.0" for u in ups), "yanked release planned")
        # the new export imports again
        ex = call("GET", "/_test/export"); expect(ex.s == 200, "export"); before = {"s": summary(), "e": allexp()}
        setup(); expect(call("POST", "/_test/import", raw=ex.t).s == 204, "re-import of a stage-2 export")
        expect({"s": summary(), "e": allexp()} == before, "stage-2 export round trip")
        r = P("/freezes", {"deployment_id": "d1", "from": 20, "until": 21, "day": 16}, OPS, key="x"); expect(r.s == 201, "after round trip")
    # foreign documents
    setup(); call("POST", "/_test/import", raw=doc)
    ref = {"s": summary(), "e": allexp()}
    for d in (b"", b"{", b"[]", b"null", b"{}", b'{"hello": 1}', json.dumps(cfg()).encode(), b'"x"', json.dumps([json.loads(doc)]).encode()):
        rr = call("POST", "/_test/import", raw=d)
        expect(rr.s == 422 and rr.code == "validation_failed", f"foreign doc {d[:30]!r}: {rr.s}")
    d0 = json.loads(doc)
    if isinstance(d0, dict):
        for k in list(d0)[:10]:
            t = dict(d0); t[k] = {"bad": [1]} if not isinstance(d0[k], str) else 5
            rr = call("POST", "/_test/import", raw=json.dumps(t)); expect(rr.s == 422, f"tampered {k}: {rr.s}")
    expect({"s": summary(), "e": allexp()} == ref, "failed imports changed state")
print("IMPORT", mode, "FAIL" if fails else "PASS"); sys.exit(1 if fails else 0)
