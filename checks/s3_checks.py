"""Stage 3 checks: requires, via, plans with requirements, as_of. Written from the stage-3 text only."""
import random, json
from s2_checks import *       # check, REG, helpers (rel2, adv2, scan2, plan2, exps, dep, freeze, yank, many ...)
from s1lib import *
import s2_versions as V

REG3 = []
def check3(name, req, soft=False):
    def d(fn):
        REG3.append((name, req, soft, fn)); return fn
    return d


def rq(pkg, i=None, f=None):
    return {"package": pkg, "range": {"introduced": i, "fixed": f}}


def rel3(eco, pkg, ver, day=0, req=None, status=201, tok=FEED, key="AUTO"):
    body = dict(E(eco), package=pkg, version=ver, day=day)
    if req is not None: body["requires"] = req
    r = P("/releases", body, tok, key=key) if key != "AUTO" else P("/releases", body, tok)
    st(r, status); return r


def tops_oracle(running, needs):
    """running: {(eco,pkg): ver}; needs(key, ver) -> [(key, range)] ; returns {key: [names]}"""
    edges = {k: [d for d, _ in needs(k, v) if d in running] for k, v in running.items()}
    required = {d for ds in edges.values() for d in ds}
    via = {k: set() for k in running}
    for top in sorted(set(running) - required):
        seen, stack = set(), [top]
        while stack:
            k = stack.pop()
            if k in seen: continue
            seen.add(k); via[k].add(top[1]); stack.extend(edges[k])
    return {k: sorted(v) for k, v in via.items()}


# ------------------------------------------------------------------ requires on releases
@check3("req.record_shape", "A release without requires requires nothing; the release record always shows requires, [] when there is none; with requires it shows them as given")
def _():
    setup()
    r = rel3(None, "libz", "1.0.0"); eq(r.j["release"].get("requires"), [], "no requires -> []")
    r = rel3("wren", "api", "2.1.0", day=3, req=[rq("libz", "1.2.0", "2.0.0")])
    eq(r.j["release"]["requires"], [rq("libz", "1.2.0", "2.0.0")]); eq(r.j["release"]["ecosystem"], "wren"); eq(r.j["release"]["package"], "api")
    r = rel3("wren", "api", "2.2.0", day=3, req=[]); eq(r.j["release"]["requires"], [])
    r = rel3("heron", "x", "2.0", day=3, req=[rq("a", None, None), rq("b", "1!1.0", "1!2.0"), rq("c", "1.0", None), rq("d", None, "3.0rc1")])
    eq([x["package"] for x in r.j["release"]["requires"]], ["a", "b", "c", "d"], "order kept")
    eq(r.j["release"]["requires"][1], rq("b", "1!1.0", "1!2.0"), "range text as written")
    r = rel3("crane", "x", "1.01", day=3, req=[rq("y", "1.01", "1.2-0")]); eq(r.j["release"]["requires"], [rq("y", "1.01", "1.2-0")])
    # idempotent replay is byte for byte; a replay with another body is a key reuse
    body = {"package": "k1", "version": "1.0.0", "day": 4, "requires": [rq("libz", "1.0.0", None)]}
    r1 = P("/releases", body, FEED, key="rk1"); st(r1, 201)
    r2 = P("/releases", body, FEED, key="rk1"); eq((r2.s, r2.t), (r1.s, r1.t))
    st(P("/releases", dict(body, requires=[]), FEED, key="rk1"), 409, "idempotency_key_reuse")
    # the first release of a version stands; a second text of the same version is refused whatever it requires
    st(P("/releases", {"ecosystem": "wren", "package": "api", "version": "2.1.0+x", "day": 4, "requires": []}, FEED), 409, "already_released")
    # the required package need not be released; a deployment that runs it later is fine
    rel3("wren", "app", "1.0.0", day=4, req=[rq("never-released", None, None)])


@check3("req.validation", "A release's requires: up to 10, each {package, range} of the same ecosystem; not the release's own package, at most once; each violation is 422")
def _():
    setup(); n = [0]
    def bad(req, eco="wren", pkg="pk", note="", extra=None):
        n[0] += 1
        body = dict(E(eco), package=f"{pkg}{n[0]}", version="1.0.0", day=0, requires=req)
        if extra: body.update(extra)
        r = P("/releases", body, FEED); st(r, 422, "validation_failed", note or json.dumps(req)[:100])
    def good(req, eco="wren", note=""):
        n[0] += 1
        r = rel3(eco, f"ok{n[0]}", "1.0.0", req=req); eq(r.j["release"]["requires"], req, note)
    names = [f"r{i:02d}" for i in range(11)]
    good([rq(x) for x in names[:10]], note="10 requirements")
    bad([rq(x) for x in names], note="11 requirements")
    bad([rq("pk3")], pkg="pk", note="requires itself") if False else None
    # own package: name the release's own package
    r = P("/releases", {"ecosystem": "wren", "package": "me", "version": "1.0.0", "day": 0, "requires": [rq("me")]}, FEED); st(r, 422, "validation_failed", "own package")
    r = P("/releases", {"ecosystem": "wren", "package": "me", "version": "1.0.0", "day": 0, "requires": [rq("x"), rq("me", "1.0.0", None)]}, FEED); st(r, 422, "validation_failed", "own package, second")
    r = P("/releases", {"package": "me", "version": "1.0.0", "day": 0, "requires": [rq("me")]}, FEED); st(r, 422, "validation_failed", "own package plain")
    G("/summary")
    bad([rq("x"), rq("x")], note="same package twice")
    bad([rq("x", "1.0.0", "2.0.0"), rq("x", "3.0.0", None)], note="same package twice, different ranges")
    for notlist in ("x", 5, {"package": "x", "range": rng()}, True, 1.5):
        bad(notlist, note=f"requires not a list: {notlist!r}")
    for ent in (None, 5, "x", [], [rq("x")], {"package": "x"}, {"range": rng()}, {"package": 5, "range": rng()}, {"package": None, "range": rng()}, {"package": "x", "range": None},
                {"package": "x", "range": "1.0.0"}, {"package": "x", "range": []}, {"package": "x", "range": {"introduced": 1, "fixed": None}},
                {"package": "x", "range": {"introduced": ["1.0.0"], "fixed": None}}, {"package": "x", "range": {"introduced": {}, "fixed": None}},
                {"package": "x", "range": {"introduced": "1.0.0", "fixed": 2}}, {"package": "X", "range": rng()}, {"package": "", "range": rng()}, {"package": "-x", "range": rng()},
                {"package": "x" * 65, "range": rng()}, {"package": "a b", "range": rng()}, {"package": "x/y", "range": rng()}):
        bad([ent], note=f"bad entry {ent!r}")
    # a release in one ecosystem; bounds must be that ecosystem's versions, and introduced older than fixed
    for eco in ("plain", "wren", "heron", "crane"):
        e = None if eco == "plain" else eco
        v = {"plain": ("1.0.0", "2.0.0"), "wren": ("1.0.0-rc.1", "1.0.0"), "heron": ("1.0rc1", "1.0"), "crane": ("1.0~", "1.0")}[eco]
        good([rq("a", v[0], v[1]), rq("b", v[0], None), rq("c", None, v[1]), rq("d")], eco=e, note=eco)
        bad([rq("a", v[1], v[0])], eco=e, note=f"{eco}: introduced newer than fixed")
        bad([rq("a", v[0], v[0])], eco=e, note=f"{eco}: introduced = fixed")
        bad([rq("a", "not a version", None)], eco=e, note=f"{eco}: text")
        bad([rq("a", None, "")], eco=e, note=f"{eco}: empty text")
        bad([rq("a", "9" * 65, None)], eco=e, note=f"{eco}: too long")
    for eco, foreign in (("plain", "1!0"), ("plain", "1:0"), ("plain", "1.0.0-rc.1"), ("wren", "1!0"), ("wren", "1:0"), ("heron", "1.0.0-rc.1"), ("heron", "1:0"), ("crane", "1!0"), ("crane", "1.0.0-rc.1+")):
        e = None if eco == "plain" else eco
        if V.valid(eco, foreign): continue
        bad([rq("a", foreign, None)], eco=e, note=f"{eco}: foreign grammar {foreign}")
        bad([rq("a", None, foreign)], eco=e, note=f"{eco}: foreign grammar fixed {foreign}")
    same_text = [("heron", "2.0", "2.0.0"), ("crane", "1.1", "1.01"), ("wren", "1.0.0+a", "1.0.0+b")]
    for eco, a, b in same_text:
        bad([rq("a", a, b)], eco=eco, note=f"{eco}: same version in other text {a} {b}")
    # an unknown ecosystem is still 422 and never a 500
    r = P("/releases", {"ecosystem": "npm", "package": "z", "version": "1.0.0", "day": 0, "requires": []}, FEED); st(r, 422)
    # validation comes before stale_time and before state; a refused release changes nothing
    rel3(None, "tick", "1.0.1", day=9)
    r = P("/releases", {"package": "stale", "version": "1.0.0", "day": 2, "requires": [rq("x"), rq("x")]}, FEED); st(r, 422, "validation_failed", "422 before stale_time")
    r = P("/releases", {"package": "stale", "version": "1.0.0", "day": 2, "requires": []}, FEED); st(r, 409, "stale_time")
    eq(summary()["day"], 9, "refusals do not move the day")
    # only the feed may release
    for tok in (SCAN, OPS, T1):
        r = P("/releases", {"package": "z", "version": "1.0.0", "day": 9, "requires": [rq("x")]}, tok); st(r, 403 if tok != T1 else 403)
    st(P("/releases", {"package": "z", "version": "1.0.0", "day": 9, "requires": [rq("x")]}, None), 401)


# ------------------------------------------------------------------ via
@check3("via.basic", "Every exposure gains via: the top-level packages from which the exposure's package can be reached along requirements between packages the deployment runs, including itself when top-level; package order, no repeats, [] when none")
def _():
    setup()
    # the spec example: api and worker require libz
    for p in ("libz",): rel3("wren", p, "1.4.0")
    rel3("wren", "api", "1.0.0", req=[rq("libz", None, "1.5.0")]); rel3("wren", "worker", "1.0.0", req=[rq("libz", "1.0.0", None)])
    rel3("wren", "tool", "1.0.0")
    adv2("A1", "wren", "libz", [rng(None, "2.0.0")]); adv2("A2", "wren", "api", [rng(None, "2.0.0")]); adv2("A3", "wren", "tool", [rng(None, "2.0.0")])
    scan2("d1", [("wren", "libz", "1.4.0"), ("wren", "worker", "1.0.0"), ("wren", "api", "1.0.0"), ("wren", "tool", "1.0.0")], 1)
    ex = {(e["advisory_id"]): e for e in exps()}
    eq(ex["A1"]["via"], ["api", "worker"]); eq(ex["A2"]["via"], ["api"], "a top-level package is reached by itself"); eq(ex["A3"]["via"], ["tool"])
    for e in ex.values(): ok(list(e).count("via") == 1)
    # another deployment that runs only libz: libz is top-level there
    scan2("d3", [("wren", "libz", "1.4.0")], 1)
    got = [e["via"] for e in exps() if e["deployment_id"] == "d3" and e["advisory_id"] == "A1"]; eq(got, [["libz"]])
    # d1 loses worker: via shrinks; loses api too: libz becomes top-level
    scan2("d1", [("wren", "libz", "1.4.0"), ("wren", "api", "1.0.0")], 2)
    eq([e["via"] for e in exps() if e["deployment_id"] == "d1" and e["advisory_id"] == "A1"], [["api"]])
    scan2("d1", [("wren", "libz", "1.4.0")], 3)
    eq([e["via"] for e in exps() if e["deployment_id"] == "d1" and e["advisory_id"] == "A1"], [["libz"]])
    # a requirement on a package the deployment does not run is not an edge; requirement that does not hold is still an edge
    scan2("d1", [("wren", "libz", "1.4.0"), ("wren", "api", "1.0.0"), ("wren", "worker", "1.0.0")], 4)
    rel3("wren", "late", "1.0.0", day=4, req=[rq("libz", "9.0.0", None), rq("ghost")])
    scan2("d1", [("wren", "libz", "1.4.0"), ("wren", "late", "1.0.0")], 5)
    eq([e["via"] for e in exps() if e["deployment_id"] == "d1" and e["advisory_id"] == "A1"], [["late"]], "a requirement that does not hold still makes late a top-level package that reaches libz")
    # a team sees via on its own exposures too
    r = exposures(T1); st(r, 200); ok(all("via" in e for e in r.j["exposures"]))


@check3("via.ecosystems_and_cycles", "via: requirements are between packages of one ecosystem; cycles; chains; diamonds; names in package order; a package no top-level reaches has []")
def _():
    setup()
    # wren: chain top -> mid -> low, diamond top2 -> (m1, m2) -> low2, cycle c1 <-> c2 with c0 -> c1
    rel3("wren", "low", "1.0.0"); rel3("wren", "mid", "1.0.0", req=[rq("low")]); rel3("wren", "top", "1.0.0", req=[rq("mid")])
    rel3("wren", "low2", "1.0.0"); rel3("wren", "m1", "1.0.0", req=[rq("low2")]); rel3("wren", "m2", "1.0.0", req=[rq("low2")]); rel3("wren", "top2", "1.0.0", req=[rq("m2"), rq("m1")])
    rel3("wren", "c1", "1.0.0", req=[rq("c2")]); rel3("wren", "c2", "1.0.0", req=[rq("c1")]); rel3("wren", "c0", "1.0.0", req=[rq("c1")]); rel3("wren", "cyc-a", "1.0.0", req=[rq("cyc-b")]); rel3("wren", "cyc-b", "1.0.0", req=[rq("cyc-a")])
    # the same name in another ecosystem is a different package, never an edge
    rel3("heron", "low", "1.0"); rel3("heron", "mid", "1.0"); rel3("plain", "low", "1.0.0")
    names = [("wren", p) for p in ("low", "mid", "top", "low2", "m1", "m2", "top2", "c1", "c2", "c0", "cyc-a", "cyc-b")] + [("heron", "low"), ("heron", "mid"), ("plain", "low")]
    for i, (e, p) in enumerate(names): adv2(f"A{i:02d}", e, p, [rng()])
    run = {k: "1.0" if k[0] == "heron" else "1.0.0" for k in names}
    scan2("d1", [(e, p, v) for (e, p), v in run.items()], 1)
    rel_needs = {("wren", "mid"): [("wren", "low")], ("wren", "top"): [("wren", "mid")], ("wren", "m1"): [("wren", "low2")], ("wren", "m2"): [("wren", "low2")], ("wren", "top2"): [("wren", "m2"), ("wren", "m1")],
                 ("wren", "c1"): [("wren", "c2")], ("wren", "c2"): [("wren", "c1")], ("wren", "c0"): [("wren", "c1")], ("wren", "cyc-a"): [("wren", "cyc-b")], ("wren", "cyc-b"): [("wren", "cyc-a")]}
    want = tops_oracle(run, lambda k, v: [(d, None) for d in rel_needs.get(k, [])])
    got = {(e["ecosystem"], e["package"]): e["via"] for e in exps()}
    eq(got, want)
    eq(got[("wren", "low")], ["top"]); eq(got[("wren", "low2")], ["top2"]); eq(got[("wren", "c2")], ["c0"]); eq(got[("wren", "cyc-a")], []); eq(got[("heron", "low")], ["low"]); eq(got[("plain", "low")], ["low"])


@check3("via.random_oracle", "via: against an independent model over random requirement graphs, scans and releases (including cycles, unreleased and unrun requirements)")
def _():
    rnd = random.Random(11)
    for trial in range(4):
        setup(extra_deps=many(2))
        eco = ["wren", "plain", "heron", "crane"][trial]
        e = None if eco == "plain" else eco
        pk = [f"p{i}" for i in range(7)]
        vers = {"plain": ["1.0.0", "1.1.0", "2.0.0"], "wren": ["1.0.0", "1.1.0", "2.0.0"], "heron": ["1.0", "1.1", "2.0"], "crane": ["1.0", "1.1", "2.0"]}[eco]
        madeneeds = {}
        for p in pk:
            for v in vers:
                if rnd.random() < 0.2: continue
                others = [q for q in pk if q != p]
                req = [rq(q, rnd.choice([None, vers[0]]), rnd.choice([None, vers[2]])) for q in rnd.sample(others, rnd.choice([0, 0, 1, 2, 3]))]
                rel3(e, p, v, req=req); madeneeds[(p, v)] = [q["package"] for q in req]
        for i, p in enumerate(pk): adv2(f"A{i}", e, p, [rng()])
        for d in ("d1", "d2", "d3", "e00", "e01"):
            run = {}
            for p in pk:
                vs = [v for v in vers if (p, v) in madeneeds]
                if vs and rnd.random() < 0.7: run[p] = rnd.choice(vs)
            if not run: continue
            scan2(d, [(e, p, v) for p, v in run.items()], 1)
            want = tops_oracle({(eco, p): v for p, v in run.items()}, lambda k, v: [((eco, q), None) for q in madeneeds.get((k[1], v), [])])
            got = {x["package"]: x["via"] for x in exps(deployment_id=d)}
            eq(got, {p[1]: w for p, w in want.items()}, f"{eco} {d} run={run}")


# ------------------------------------------------------------------ plans with requirements
def bundle(day=0, base="1.0.0", eco="wren", slots_dep="d3"):
    """The spec's worked example. d3 (window every day) runs libz, api, worker at 1.0.0."""
    for v in ("1.0.0", "1.1.0", "2.0.0"): rel3(eco, "libz", v, day=day)
    rel3(eco, "api", "1.0.0", day=day, req=[rq("libz", None, "1.1.0")]); rel3(eco, "api", "2.0.0", day=day, req=[rq("libz", "1.1.0", None)])
    rel3(eco, "worker", "1.0.0", day=day, req=[rq("libz", None, "1.1.0")]); rel3(eco, "worker", "2.0.0", day=day, req=[rq("libz", "1.1.0", "2.0.0")])
    adv2("A1", eco, "libz", [rng(None, "1.1.0")], 90, day=day)
    scan2(slots_dep, [(eco, "libz", "1.0.0"), (eco, "api", "1.0.0"), (eco, "worker", "1.0.0")], day)


def ups(plan): return sorted((u["deployment_id"], u["package"], u["version"]) for u in plan)


@check3("plan.worked_example", "Plans: libz/api/worker example: three slots move both clients to 2.0.0 and libz to 1.1.0 together; two slots may leave the exposure open but must not break a requirement")
def _():
    for slots, want in ((3, [("d3", "api", "2.0.0"), ("d3", "libz", "1.1.0"), ("d3", "worker", "2.0.0")]), (4, None), (1000, None), (2, [])):
        setup(); bundle()
        got = ups(plan2(1, slots))
        eq(got, want if want is not None else [("d3", "api", "2.0.0"), ("d3", "libz", "1.1.0"), ("d3", "worker", "2.0.0")], f"slots={slots}")
    for slots in (0, 1):
        setup(); bundle(); eq(plan2(1, slots), [], f"slots={slots}")


@check3("plan.example_not_in_window_or_frozen_or_yanked", "Plans: the bundle is moved only on a window day of a deployment that is not frozen; a yanked libz 1.1.0 leaves no valid set")
def _():
    setup(); bundle(); freeze("d3", 2, 2, 1)
    eq(plan2(2, 3), [], "frozen day"); eq(len(plan2(3, 3)), 3, "unfrozen day")
    setup(); bundle(); yank("wren", "libz", "1.1.0", day=1)
    eq(plan2(2, 10), [], "libz 1.1.0 yanked: libz 2.0.0 breaks worker, so no set closes the exposure")
    setup(); bundle(); rel3("wren", "worker", "3.0.0", day=1, req=[rq("libz", "2.0.0", None)]); yank("wren", "libz", "1.1.0", day=1)
    eq(ups(plan2(2, 3)), [("d3", "api", "2.0.0"), ("d3", "libz", "2.0.0"), ("d3", "worker", "3.0.0")], "libz 2.0.0 with worker 3.0.0")


@check3("plan.rule3_requirements", "Plans rule 3: after the deployment's upgrades are carried out together every requirement of an upgraded package holds (the required package must be run, inside the range) and so does every requirement on an upgraded package")
def _():
    # 1. an upgrade whose release requires a package the deployment does not run is not allowed
    setup(); rel3(None, "app", "1.0.0"); rel3(None, "app", "2.0.0", req=[rq("extra", "1.0.0", None)]); rel3(None, "extra", "1.0.0")
    adv2("A1", None, "app", [rng(None, "2.0.0")], 80); scan2("d3", [(None, "app", "1.0.0")], 1)
    eq(plan2(2, 10), [], "app 2.0.0 requires extra, which d3 does not run: the requirement would not hold")
    scan2("d3", [(None, "app", "1.0.0"), (None, "extra", "1.0.0")], 2)
    eq(ups(plan2(3, 10)), [("d3", "app", "2.0.0")], "extra runs inside the range now")
    # 2. requirement of an upgraded package on a package not in range, though upgradeable together
    setup(); rel3(None, "lib", "1.0.0"); rel3(None, "lib", "2.0.0"); rel3(None, "app", "1.0.0", req=[rq("lib", None, "2.0.0")]); rel3(None, "app", "2.0.0", req=[rq("lib", "2.0.0", None)])
    adv2("A1", None, "app", [rng(None, "2.0.0")], 80); scan2("d3", [(None, "lib", "1.0.0"), (None, "app", "1.0.0")], 1)
    eq(ups(plan2(2, 2)), [("d3", "app", "2.0.0"), ("d3", "lib", "2.0.0")], "app and lib together, 2 slots")
    setup(); rel3(None, "lib", "1.0.0"); rel3(None, "lib", "2.0.0"); rel3(None, "app", "1.0.0", req=[rq("lib", None, "2.0.0")]); rel3(None, "app", "2.0.0", req=[rq("lib", "2.0.0", None)])
    adv2("A1", None, "app", [rng(None, "2.0.0")], 80); scan2("d3", [(None, "lib", "1.0.0"), (None, "app", "1.0.0")], 1)
    eq(plan2(2, 1), [], "one slot is not enough for the set")
    # 3. requirement on an upgraded package from a package that is NOT upgraded: lib alone cannot move beyond what app accepts
    setup(); rel3(None, "lib", "1.0.0"); rel3(None, "lib", "2.0.0"); rel3(None, "app", "1.0.0", req=[rq("lib", None, "2.0.0")])
    adv2("A1", None, "lib", [rng(None, "2.0.0")], 80); scan2("d3", [(None, "lib", "1.0.0"), (None, "app", "1.0.0")], 1)
    eq(plan2(2, 10), [], "app 1.0.0 (not upgradable) requires lib below 2.0.0")
    rel3(None, "app", "1.1.0", req=[rq("lib", None, None)], day=2)
    eq(ups(plan2(3, 10)), [("d3", "app", "1.1.0"), ("d3", "lib", "2.0.0")], "app 1.1.0 allows lib 2.0.0")
    # 4. an unmet requirement that already did not hold does not forbid upgrades of unrelated packages
    setup(); rel3(None, "x", "1.0.0"); rel3(None, "x", "1.1.0"); rel3(None, "y", "1.0.0", req=[rq("zz", "1.0.0", None)])
    adv2("A1", None, "x", [rng(None, "1.1.0")], 80); scan2("d3", [(None, "x", "1.0.0"), (None, "y", "1.0.0")], 1)
    eq(ups(plan2(2, 10)), [("d3", "x", "1.1.0")], "y's unmet requirement on zz is unrelated to x")
    # 5. the oldest version that closes the exposure and is allowed: not the newest
    setup(); bundle(); rel3("wren", "libz", "1.2.0", day=0); rel3("wren", "libz", "1.1.5", day=0)
    # libz 1.1.5 and 1.2.0 are fine for api 2.0.0 (>=1.1.0) and worker 2.0.0 ([1.1.0,2.0.0)) but the oldest closing version is 1.1.0
    # (checked through the plan: the policy is not mandatory, rule 3/4 are, so only the allowed set is asserted)
    for u in plan2(1, 3):
        ok(u["version"] in ("2.0.0", "1.1.0", "1.1.5", "1.2.0"))
    # 6. across ecosystems: a heron package's requirement is on a heron package
    setup(); rel3("heron", "lib", "1.0"); rel3("heron", "lib", "2.0"); rel3("heron", "app", "1.0", req=[rq("lib", None, "2.0")]); rel3("heron", "app", "2.0", req=[rq("lib", "2.0", None)])
    rel3("wren", "lib", "1.0.0"); rel3("wren", "lib", "2.0.0")
    adv2("A1", "heron", "app", [rng(None, "2.0")], 80); scan2("d3", [("heron", "lib", "1.0"), ("heron", "app", "1.0"), ("wren", "lib", "1.0.0")], 1)
    eq(sorted((u["ecosystem"], u["package"], u["version"]) for u in plan2(2, 5)), [("heron", "app", "2.0"), ("heron", "lib", "2.0")], "the wren lib is unrelated")


@check3("plan.rule4_fills_slots", "Plans rule 4: fewer than slots slots only when no set of upgrades of one deployment, allowed together, would close an open exposure")
def _():
    # two deployments, each needing a bundle; slots 3 -> exactly one bundle; slots 6 -> both. (plain: every upgrade a slot)
    setup(extra_deps=many(1))
    for v in ("1.0.0", "1.1.0", "2.0.0"): rel3(None, "libz", v)
    rel3(None, "api", "1.0.0", req=[rq("libz", None, "1.1.0")]); rel3(None, "api", "2.0.0", req=[rq("libz", "1.1.0", None)])
    rel3(None, "worker", "1.0.0", req=[rq("libz", None, "1.1.0")]); rel3(None, "worker", "2.0.0", req=[rq("libz", "1.1.0", "2.0.0")])
    adv2("A1", None, "libz", [rng(None, "1.1.0")], 90)
    for d in ("d3", "e00"): scan2(d, [(None, "libz", "1.0.0"), (None, "api", "1.0.0"), (None, "worker", "1.0.0")], 1)
    for slots, n in ((2, 0), (3, 3), (4, 3), (5, 3), (6, 6), (50, 6)):
        setup(extra_deps=many(1))
        for v in ("1.0.0", "1.1.0", "2.0.0"): rel3(None, "libz", v)
        rel3(None, "api", "1.0.0", req=[rq("libz", None, "1.1.0")]); rel3(None, "api", "2.0.0", req=[rq("libz", "1.1.0", None)])
        rel3(None, "worker", "1.0.0", req=[rq("libz", None, "1.1.0")]); rel3(None, "worker", "2.0.0", req=[rq("libz", "1.1.0", "2.0.0")])
        adv2("A1", None, "libz", [rng(None, "1.1.0")], 90)
        for d in ("d3", "e00"): scan2(d, [(None, "libz", "1.0.0"), (None, "api", "1.0.0"), (None, "worker", "1.0.0")], 1)
        got = plan2(2, slots)
        eq(len(got), n, f"slots={slots}: {ups(got)}")
        for d in {u["deployment_id"] for u in got}:
            eq(sorted((u["package"], u["version"]) for u in got if u["deployment_id"] == d), [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")])
    # a cheaper way exists: another exposure of the same deployment closes with one slot, the bundle needs three
    setup(extra_deps=many(1))
    for v in ("1.0.0", "1.1.0"): rel3(None, "tiny", v)
    adv2("T1", None, "tiny", [rng(None, "1.1.0")], 10)
    for v in ("1.0.0", "1.1.0", "2.0.0"): rel3(None, "libz", v)
    rel3(None, "api", "1.0.0", req=[rq("libz", None, "1.1.0")]); rel3(None, "api", "2.0.0", req=[rq("libz", "1.1.0", None)])
    rel3(None, "worker", "1.0.0", req=[rq("libz", None, "1.1.0")]); rel3(None, "worker", "2.0.0", req=[rq("libz", "1.1.0", "2.0.0")])
    adv2("A1", None, "libz", [rng(None, "1.1.0")], 90)
    scan2("d3", [(None, "libz", "1.0.0"), (None, "api", "1.0.0"), (None, "worker", "1.0.0"), (None, "tiny", "1.0.0")], 1)
    u = plan2(2, 2); eq(ups(u), [("d3", "tiny", "1.1.0")], "two slots: the bundle does not fit, tiny does and rule 4 requires it")
    u = plan2(3, 3); ok(len(u) in (1, 3), f"three slots: the bundle (3) or tiny alone (then no set fits the 2 left): {ups(u)}")
    ok(len(u) == 3 or ups(u) == [("d3", "tiny", "1.1.0")])
    u = plan2(4, 4); eq(len(u), 4, "four slots: bundle and tiny")


# ------------------------------------------------------------------ reading the past
def snapshot(deps):
    return {"exp": allexp(), "sum": summary(), "dep": {d: dep(d) for d in deps}}


def build_history(rnd, days=14, eco_list=("wren", "plain"), npk=5, deps=("d1", "d2", "d3", "e00", "e01")):
    """Random quarter; returns {day: live snapshot at the end of that day}."""
    snaps = {}
    vers = {"wren": ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0"], "plain": ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0"]}
    pk = {e: [f"{e[0]}{i}" for i in range(npk)] for e in eco_list}
    released = {}; adv_ids = []; scanned = {d: None for d in deps}
    n_adv = 0
    for day in range(days):
        advance(day) if False else rel3("plain", "tick", f"0.{day}.0", day=day)
        for _ in range(rnd.randint(0, 5)):
            e = rnd.choice(eco_list); p = rnd.choice(pk[e]); v = rnd.choice(vers[e])
            if (e, p, v) in released: continue
            others = [q for q in pk[e] if q != p]
            req = [rq(q, rnd.choice([None, "1.0.0"]), rnd.choice([None, "2.1.0", "2.0.0"])) for q in rnd.sample(others, rnd.choice([0, 0, 1, 2]))]
            rel3(None if e == "plain" else e, p, v, day=day, req=req); released[(e, p, v)] = True
        for _ in range(rnd.randint(0, 2)):
            e = rnd.choice(eco_list); p = rnd.choice(pk[e]); a, b = sorted(rnd.sample(range(5), 2))
            n_adv += 1; aid = f"A{n_adv:03d}"
            adv2(aid, None if e == "plain" else e, p, [rng(vers[e][a], vers[e][b])], rnd.randint(0, 100), rnd.choice([0, 500, 1000]), day=day); adv_ids.append(aid)
        if adv_ids and rnd.random() < 0.4:
            a = rnd.choice(adv_ids)
            r = P(f"/advisories/{a}/exploited", {"day": day}, FEED); ok(r.s in (200, 409))
        for d in deps:
            if rnd.random() < 0.5:
                have = [(e, p, v) for (e, p, v) in released]
                if not have: continue
                run = {}
                for (e, p, v) in rnd.sample(have, min(len(have), rnd.randint(1, 6))): run[(e, p)] = v
                scan2(d, [(None if e == "plain" else e, p, v) for (e, p), v in run.items()], day)
        if rnd.random() < 0.5:
            d = rnd.choice(deps)
            r = P(f"/deployments/{d}/changes", {"day": day, "criticality": rnd.randint(1, 5)}, OPS); st(r, 200)
        snaps[day] = snapshot(deps)
    return snaps


@check3("asof.errors", "as_of must be an integer from 0 to the highest accepted day, otherwise 422 validation_failed (exposures, summary, deployments)")
def _():
    setup(); rel3(None, "libz", "1.0.0", day=5)
    for path in ("/exposures", "/summary", "/deployments/d1"):
        for good in (0, 3, 5):
            r = G(f"{path}?as_of={good}"); st(r, 200, msg=f"{path} as_of={good}")
        for bad in ("6", "7", "100", "-1", "x", "", "1.5", "1e1", "0x1", "null", "true", "5.0", "1,2", "99999999999999999999", " 1", "1 "):
            r = G(f"{path}?as_of=" + bad.replace(" ", "%20")); st(r, 422, "validation_failed", f"{path} as_of={bad!r}")
    # as_of with other parameters; limit and after are checked first but every failure is a 422
    st(G("/exposures?as_of=5&limit=0"), 422); st(G("/exposures?as_of=9&limit=5"), 422); st(G("/exposures?as_of=2&limit=501"), 422)
    st(G("/exposures?as_of=x&ecosystem=wren"), 422); st(G("/exposures?as_of=2&ecosystem=nope"), 422)
    # permissions and 404 unchanged
    st(G("/summary?as_of=1", T1), 403); st(G("/summary?as_of=1", None), 401); st(G("/exposures?as_of=1", None), 401)
    st(G("/deployments/d3?as_of=1", T1), 404); st(G("/deployments/nope?as_of=1"), 404); st(G("/deployments/d1?as_of=1", T1), 200)
    # before any request: highest day 0 -> only 0 is allowed
    setup(); st(G("/summary?as_of=0"), 200); st(G("/summary?as_of=1"), 422)
    r = G("/summary?as_of=0"); eq(r.j, summary())


@check3("asof.random_history", "as_of: the fleet as it stood at the end of that day (version and via, exploited, overdue, summary weights on that day, deployment criticality/windows/latest scan), against what the live service showed at the end of each day")
def _():
    for seed in (3, 4, 5):
        rnd = random.Random(seed)
        setup(extra_deps=many(2))
        deps = ("d1", "d2", "d3", "e00", "e01")
        snaps = build_history(rnd, days=14, deps=deps)
        hi = max(snaps)
        for day in sorted(snaps, reverse=True):
            s = snaps[day]
            got = allexp(**{"as_of": day})
            eq(got, s["exp"], f"seed {seed} exposures as_of={day}")
            r = G(f"/summary?as_of={day}"); st(r, 200); eq(r.j, s["sum"], f"seed {seed} summary as_of={day}")
            eq(r.j["day"], day)
            for d in deps:
                r = G(f"/deployments/{d}?as_of={day}"); st(r, 200); eq(r.j["deployment"], s["dep"][d], f"seed {seed} {d} as_of={day}")
        live = snaps[hi]; eq(allexp(), live["exp"]); eq(summary(), live["sum"])
        # a team sees its own at a past day; filters, paging and limits apply
        tot = 0
        for day in (2, 6, hi - 1):
            want = snaps[day]["exp"]; tot += len(want)
            r = exposures(T1, as_of=day, limit=500); st(r, 200)
            eq([x for x in r.j["exposures"]], [x for x in want if x["deployment_id"] in ("d1", "d2", "e00", "e01")], f"team1 as_of={day}")
            for eco in ("wren", "plain"):
                eq(allexp(as_of=day, ecosystem=eco), [x for x in want if x["ecosystem"] == eco], f"{eco} as_of={day}")
            eq(allexp(as_of=day, deployment_id="d1"), [x for x in want if x["deployment_id"] == "d1"])
            seen, after = [], None
            while True:
                q = dict(as_of=day, limit=3)
                if after: q["after"] = after
                r = exposures(**q); st(r, 200); rows = r.j["exposures"]; seen += rows; ok(len(rows) <= 3)
                if not r.j["has_more"]: break
                after = f'{rows[-1]["deployment_id"]}/{rows[-1]["advisory_id"]}'
            eq(seen, want, f"paged as_of={day}")
        ok(tot > 0, "the random history has exposures to compare")
        # reading the past changes nothing
        eq(allexp(), live["exp"]); eq(summary(), live["sum"])


@check3("asof.explicit_semantics", "as_of: nothing later than the day shows; exploited is exploited_day <= as_of; overdue is as_of > fix_by; weights use that day's criticality; a deployment's last_scan_day is null before its first scan")
def _():
    setup(); rel3(None, "libz", "1.0.0", day=1); rel3(None, "libz", "1.1.0", day=1)
    adv2("A1", None, "libz", [rng(None, "1.1.0")], 95, 100, day=2)
    scan2("d3", [(None, "libz", "1.0.0")], 3)
    st(P("/advisories/A1/exploited", {"day": 6}, FEED), 200)
    st(P("/deployments/d3/changes", {"day": 8, "criticality": 2, "windows": [1]}, OPS), 200)
    scan2("d3", [(None, "libz", "1.1.0")], 15)
    rel3(None, "tick", "0.0.1", day=200)
    eq(allexp(), [], "closed by the day-15 scan")
    eq(allexp(as_of=2), [], "advisory on day 2, no scan yet")
    e3 = allexp(as_of=3); eq(len(e3), 1); eq(e3[0]["version"], "1.0.0"); eq(e3[0]["exploited"], False, "flag came on day 6"); eq(e3[0]["opened_day"], 3)
    due = e3[0]["fix_by"]; ok(3 < due < 15, f"fix_by {due}")
    for d in (5, 6, 9, due, due + 1, 14):
        e = allexp(as_of=d); eq(len(e), 1, f"as_of={d}"); eq(e[0]["exploited"], d >= 6, f"as_of={d}"); eq(e[0]["overdue"], d > due, f"as_of={d} overdue vs fix_by {due}")
        eq(e[0]["fix_by"], due); eq(e[0]["version"], "1.0.0"); eq(e[0]["via"], ["libz"])
        crit = 5 if d < 8 else 2
        eq(G(f"/summary?as_of={d}").j, {"day": d, "open_exposures": 1, "overdue": int(d > due), "exploited_open": int(d >= 6), "risk": crit * 95 * (10 if d >= 6 else 1) * (5 if d > due else 1)}, f"summary as_of={d}")
    eq(allexp(as_of=15), [], "the scan of day 15 is included in as_of=15")
    d2 = G("/deployments/d3?as_of=2").j["deployment"]; eq(d2["last_scan_day"], None); eq(d2["packages"], []); eq(d2["criticality"], 5)
    d7 = G("/deployments/d3?as_of=7").j["deployment"]; eq(d7["last_scan_day"], 3); eq(d7["criticality"], 5); eq(d7["windows"], [0, 1, 2, 3, 4, 5, 6]); eq(d7["packages"][0]["version"], "1.0.0")
    d8 = G("/deployments/d3?as_of=8").j["deployment"]; eq(d8["criticality"], 2); eq(d8["windows"], [1]); eq(d8["last_scan_day"], 3)
    d15 = G("/deployments/d3?as_of=15").j["deployment"]; eq(d15["last_scan_day"], 15); eq(d15["packages"][0]["version"], "1.1.0")
    eq(G("/deployments/d3").j["deployment"], d15)


@check3("req.unknown_fields", "A requirement or a range with an unknown field is 422 (the stage-1 rule that bodies carry only the named fields)")
def _():
    setup()
    for ent in ({"package": "x", "range": rng(), "extra": 1}, {"package": "x", "range": dict(rng(), extra=1)}, {"package": "x", "range": {"introduced": None}}, {"package": "x", "range": {"fixed": None}}, {"package": "x", "range": {}}, {"package": "x", "range": rng(), "ecosystem": "wren"}):
        r = P("/releases", {"package": "u1", "version": "1.0.0", "day": 0, "requires": [ent]}, FEED); st(r, 422, "validation_failed", json.dumps(ent))
    r = P("/releases", {"package": "u2", "version": "1.0.0", "day": 0, "requires": [], "extra": 1}, FEED); st(r, 422, "validation_failed", "unknown release field")


@check3("asof.limit_error_wins", "as_of is checked after limit and after: with both bad, the limit/after error is the one reported")
def _():
    setup(); rel3(None, "libz", "1.0.0", day=5)
    for q, word in (("limit=0&as_of=99", "limit"), ("limit=501&as_of=x", "limit"), ("as_of=x&limit=abc", "limit"), ("after=%00&as_of=99", "after"), ("after=zz&as_of=99", "after")):
        r = G("/exposures?" + q); st(r, 422, "validation_failed", q)
        ok(word in json.dumps(r.j).lower(), f"{q}: expected the {word} error first, got {r.t[:200]}")
    r = G("/exposures?as_of=99&limit=5"); st(r, 422); ok("as_of" in r.t.lower(), r.t)
