"""S1-T5: the lead's re-read gaps. One named check per item (t5.1 ... t5.8; item 3 is s1_t5_restart.py)."""
import copy, json, concurrent.futures as cf
from s1lib import *
from s1_contract import A1, scan_raw

REG = []


def check(name, req, soft=False):
    def d(fn):
        REG.append((name, req, soft, fn))
        return fn
    return d


def world_snapshot():
    out = {"sum": summary(), "exp": allexp()}
    for d in ("d1", "d2", "d3"):
        r = G(f"/deployments/{d}"); out[d] = (r.s, r.j)
    out["tokens"] = [call("GET", "/summary", tok=t).s for t in (OPS, FEED, SCAN, T1, T2)]
    return out


def seeded():
    setup()
    rel("libz", "1.0.0"); rel("libz", "1.2.0")
    adv("A1", "libz", [rng("1.0.0", "1.2.0")], 75, 120, day=2)
    scan("d1", [("libz", "1.0.0")], 3)
    P("/tokens", {"team_id": "t2", "token": "t2-moved", "day": 4}, OPS)
    plan(5, 1)


@check("t5.1.reset_uniqueness_empty", "§4 Ids and tokens are unique non-empty strings (reset 422, state unchanged)")
def _():
    seeded()
    before = world_snapshot()
    g = cfg()
    def m(f):
        c = copy.deepcopy(g); f(c); return c
    cases = {
        "dup team_id": m(lambda c: c["teams"].append({"team_id": "t1", "token": "zzz"})),
        "dup deployment_id": m(lambda c: c["deployments"].append(dict(c["deployments"][0]))),
        "dup deployment_id other fields": m(lambda c: c["deployments"].append({"deployment_id": "d1", "team_id": "t2", "criticality": 1, "windows": [1]})),
        "team token == feed": m(lambda c: c["teams"][0].update(token=c["feed_token"])),
        "team token == scanner": m(lambda c: c["teams"][1].update(token=c["scanner_token"])),
        "team token == ops": m(lambda c: c["teams"][1].update(token=c["ops_token"])),
        "two team tokens equal": m(lambda c: c["teams"][1].update(token=c["teams"][0]["token"])),
        "feed == scanner": m(lambda c: c.update(scanner_token=c["feed_token"])),
        "feed == ops": m(lambda c: c.update(ops_token=c["feed_token"])),
        "scanner == ops": m(lambda c: c.update(ops_token=c["scanner_token"])),
        "empty team_id": m(lambda c: (c["teams"][0].update(team_id=""), c["deployments"][0].update(team_id=""), c["deployments"][1].update(team_id=""))),
        "empty deployment_id": m(lambda c: c["deployments"][0].update(deployment_id="")),
        "empty team token": m(lambda c: c["teams"][0].update(token="")),
        "empty feed": m(lambda c: c.update(feed_token="")),
        "empty scanner": m(lambda c: c.update(scanner_token="")),
        "empty ops": m(lambda c: c.update(ops_token="")),
        "null token": m(lambda c: c.update(feed_token=None)),
        "numeric team_id": m(lambda c: c["teams"][0].update(team_id=1)),
    }
    bad = []
    for label, body in cases.items():
        r = call("POST", "/_test/reset", body=body)
        if r.s != 422 or r.code != "validation_failed":
            bad.append((label, r.s))
            seeded()
            before = world_snapshot()
    ok(not bad, f"accepted: {bad}")
    eq(world_snapshot(), before, "state changed by an invalid reset")


@check("t5.2.reset_unknown_team", "§4 Every deployment's team_id is a listed team (reset 422, state unchanged)")
def _():
    seeded()
    before = world_snapshot()
    c = cfg(); c["deployments"][2]["team_id"] = "ghost"
    st(call("POST", "/_test/reset", body=c), 422, "validation_failed")
    c = cfg(); c["teams"] = c["teams"][:1]     # t2 no longer listed, d3 still references it
    st(call("POST", "/_test/reset", body=c), 422, "validation_failed")
    c = cfg(); c["teams"] = []
    st(call("POST", "/_test/reset", body=c), 422, "validation_failed")
    c = cfg(); c["deployments"][0]["team_id"] = "T1"      # ids are case-sensitive
    st(call("POST", "/_test/reset", body=c), 422, "validation_failed")
    eq(world_snapshot(), before, "state changed")


@check("t5.4.concurrent_retries", "§1 all operations incl. concurrent requests and retries: one effect for one key, identical responses; one plan per day")
def _():
    setup()
    rel("libz", "1.0.0"); rel("libz", "1.2.0")
    adv("A1", "libz", [rng("1.0.0", "1.2.0")], 75, 120, day=0)
    scan("d1", [("libz", "1.0.0")], 0)
    cases = {
        "release": ("/releases", {"package": "cc", "version": "1.0.0", "day": 1}, FEED),
        "advisory": ("/advisories", dict(A1, advisory_id="CA", day=1), FEED),
        "exploited": ("/advisories/A1/exploited", {"day": 1}, FEED),
        "scan": ("/deployments/d2/scans", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN),
        "change": ("/deployments/d2/changes", {"day": 1, "criticality": 4}, OPS),
        "token": ("/tokens", {"team_id": "t2", "token": "cc-tok", "day": 1}, OPS),
        "plan": ("/plans", {"day": 3, "slots": 5}, OPS),
    }
    for name, (path, body, tok) in cases.items():
        key = "cc-" + name
        with cf.ThreadPoolExecutor(20) as ex:
            rs = list(ex.map(lambda _: P(path, body, tok, key=key), range(20)))
        ok(len({(r.s, r.t) for r in rs}) == 1, f"{name}: responses differ {[(r.s) for r in rs]}")
        ok(rs[0].s in (200, 201), f"{name}: first response {rs[0]}")
    eq(len([e for e in allexp() if e["advisory_id"] == "A1"]), 2, "one scan effect: d1 and d2 exposed")
    eq(G("/advisories/A1").j["advisory"]["exploited_day"], 1)
    st(G("/deployments/d3", "cc-tok"), 200)
    eq(gdep("d2")["criticality"], 4)
    st(P("/releases", {"package": "cc", "version": "1.0.0", "day": 3}, FEED), 409, "already_released")
    eq(P("/plans", {"day": 3, "slots": 5}, OPS).code, "already_planned")
    # two concurrent plans, same day, different keys
    for day in (10, 11, 12, 13):
        with cf.ThreadPoolExecutor(2) as ex:
            rs = list(ex.map(lambda i: P("/plans", {"day": day, "slots": 1 + i}, OPS), range(2)))
        eq(sorted(r.s for r in rs), [201, 409], f"day {day}")
        ok(any(r.code == "already_planned" for r in rs))
    # 20 concurrent with the same key but different bodies: first wins, rest reuse-409
    def one(i): return P("/releases", {"package": "cd", "version": f"1.{i}.0", "day": 20}, FEED, key="cd-key")
    with cf.ThreadPoolExecutor(20) as ex:
        rs = list(ex.map(one, range(20)))
    cs = sorted(r.s for r in rs)
    eq(cs.count(201), 1, str(cs)); eq(cs.count(409), 19, str(cs))
    ok(all(r.code == "idempotency_key_reuse" for r in rs if r.s == 409))


def gdep(d, tok=OPS):
    r = G(f"/deployments/{d}", tok); st(r, 200); return r.j["deployment"]


@check("t5.5.token_taken_replaced", "§5 a new token equal to one replaced since reset is 409 token_taken; the replaced token is 401")
def _():
    setup()
    st(P("/tokens", {"team_id": "t1", "token": "t1-b", "day": 0}, OPS), 200)
    st(G("/deployments/d1", T1), 401, "unauthenticated")
    for claimant in ({"team_id": "t1"}, {"team_id": "t2"}, {"role": "feed"}, {"role": "scanner"}):
        st(P("/tokens", dict(claimant, token=T1, day=0), OPS), 409, "token_taken", str(claimant))
    st(G("/deployments/d1", T1), 401)
    st(P("/tokens", {"role": "feed", "token": "feed-b", "day": 0}, OPS), 200)
    st(P("/releases", {"package": "x", "version": "1.0.0", "day": 0}, FEED), 401)
    st(P("/tokens", {"team_id": "t1", "token": FEED, "day": 0}, OPS), 409, "token_taken")
    st(P("/tokens", {"role": "scanner", "token": "scan-b", "day": 0}, OPS), 200)
    st(P("/tokens", {"role": "feed", "token": SCAN, "day": 0}, OPS), 409, "token_taken")
    st(P("/tokens", {"role": "feed", "token": "feed-b", "day": 0}, OPS), 409, "token_taken")   # own current token
    st(P("/tokens", {"role": "feed", "token": "feed-c", "day": 0}, OPS), 200)
    st(P("/tokens", {"role": "scanner", "token": "feed-b", "day": 0}, OPS), 409, "token_taken")  # held and replaced
    st(P("/tokens", {"team_id": "t1", "token": OPS, "day": 0}, OPS), 409, "token_taken")


@check("t5.6.plan_empty_cases", "§10 slots=0 -> 201 no upgrades; a day nobody's windows include -> empty; never-scanned deployment gets none")
def _():
    deps = [{"deployment_id": "w2", "team_id": "t1", "criticality": 3, "windows": [2]},
            {"deployment_id": "w5", "team_id": "t1", "criticality": 3, "windows": [5]},
            {"deployment_id": "never", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}]
    setup(deps=deps)
    rel("libz", "1.0.0"); rel("libz", "1.2.0")
    adv("A1", "libz", [rng("1.0.0", "1.2.0")], 90, 1)
    scan("w2", [("libz", "1.0.0")], 1); scan("w5", [("libz", "1.0.0")], 1)
    p = plan(2, 0); eq(p.j, {"plan": {"day": 2, "slots": 0, "upgrades": []}})
    p = plan(3, 10); eq(p.j["plan"]["upgrades"], [], "day 3: no deployment has window 3")
    p = plan(4, 10); eq(p.j["plan"]["upgrades"], [])
    p = plan(7 + 2, 10)      # 9 mod 7 = 2 -> w2 only; 'never' has all windows but runs nothing
    eq(p.j["plan"]["upgrades"], [{"deployment_id": "w2", "package": "libz", "version": "1.2.0"}])
    p = plan(12, 10)         # 12 mod 7 = 5 -> w5 only
    eq(p.j["plan"]["upgrades"], [{"deployment_id": "w5", "package": "libz", "version": "1.2.0"}])
    eq(gdep("never")["packages"], []); eq(gdep("never")["last_scan_day"], None)
    p = plan(13, 1000)       # 6: nobody has 6 ... and 'never' has 6 but runs nothing
    eq(p.j["plan"]["upgrades"], [])


@check("t5.7.exposures_after_and_500", "§9 after naming a non-existent exposure continues from its sort position; limit=500 paging covers each exactly once")
def _():
    setup()
    rel("libz", "1.0.0")
    def a(i): adv(f"X{i:04d}", "libz", [rng()], 10, 1)
    with cf.ThreadPoolExecutor(8) as ex:
        list(ex.map(a, range(600)))
    scan("d1", [("libz", "1.0.0")], 1); scan("d2", [("libz", "1.0.0")], 1)
    want = [(d, f"X{i:04d}") for d in ("d1", "d2") for i in range(600)]
    seen, after, pages = [], None, 0
    while True:
        q = {"limit": 500}
        if after: q["after"] = after
        r = exposures(**q); st(r, 200); pages += 1
        seen += [(e["deployment_id"], e["advisory_id"]) for e in r.j["exposures"]]
        if not r.j["has_more"]: break
        eq(len(r.j["exposures"]), 500); after = "%s/%s" % seen[-1]
    eq(pages, 3); eq(seen, want, "each exactly once, in order")
    r = exposures(limit=500); eq((len(r.j["exposures"]), r.j["has_more"]), (500, True))
    r = exposures(limit=500, after="d1/X0099"); eq(r.j["has_more"], True)
    r = exposures(after="d1/X0100x", limit=3)      # no such exposure: sorts between X0100 and X0101
    eq([e["advisory_id"] for e in r.j["exposures"]], ["X0101", "X0102", "X0103"])
    r = exposures(after="d1/A", limit=1); eq((r.j["exposures"][0]["deployment_id"], r.j["exposures"][0]["advisory_id"]), ("d1", "X0000"))
    r = exposures(after="d0/zzz", limit=1); eq(r.j["exposures"][0]["deployment_id"], "d1")
    r = exposures(after="d1/zzzz", limit=1); eq(r.j["exposures"][0]["deployment_id"], "d2")
    r = exposures(after="d3/a"); eq(r.j, {"exposures": [], "has_more": False})
    r = exposures(T1, limit=500, after="d1/X0599x"); eq(r.j["exposures"][0]["deployment_id"], "d2")
    r = exposures(T1, deployment_id="d2", after="d2/X0597x"); eq(len(r.j["exposures"]), 2)


@check("t5.8.key_two_callers", "§12 the same key used by two different callers is independent (no idempotency_key_reuse)")
def _():
    setup()
    rel("libz", "1.0.0")
    k = "same-key-for-all"
    r_feed = P("/releases", {"package": "k1", "version": "1.0.0", "day": 0}, FEED, key=k); st(r_feed, 201)
    r_scan = P("/deployments/d1/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN, key=k); st(r_scan, 200)
    r_ops = P("/plans", {"day": 1, "slots": 2}, OPS, key=k); st(r_ops, 201)
    r_ops2 = P("/deployments/d2/changes", {"day": 1, "criticality": 2}, OPS, key=k)
    st(r_ops2, 409, "idempotency_key_reuse")             # the same caller (ops) on another path
    for tok, path, body, first in ((FEED, "/releases", {"package": "k1", "version": "1.0.0", "day": 0}, r_feed),
                                   (SCAN, "/deployments/d1/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, r_scan),
                                   (OPS, "/plans", {"day": 1, "slots": 2}, r_ops)):
        r = P(path, body, tok, key=k); eq((r.s, r.j), (first.s, first.j), path)
    # after the feed token is replaced, feed's key is still the feed's, not shared with the scanner
    st(P("/tokens", {"role": "feed", "token": "feed-2", "day": 1}, OPS), 200)
    r = P("/releases", {"package": "k1", "version": "1.0.0", "day": 0}, "feed-2", key=k); eq((r.s, r.j), (r_feed.s, r_feed.j))
    st(P("/releases", {"package": "k2", "version": "1.0.0", "day": 1}, "feed-2", key=k), 409, "idempotency_key_reuse")
