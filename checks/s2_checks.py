"""Stage 2 checks: ecosystems, versions, shared slots, yanks, freezes. Written from the stage-2 text only."""
import copy, json, concurrent.futures as cf
from s1lib import *
import s2_versions as V

REG = []
ECOS = ["plain", "wren", "heron", "crane"]


def check(name, req, soft=False):
    def d(fn):
        REG.append((name, req, soft, fn))
        return fn
    return d


def E(eco):
    return {} if eco is None else {"ecosystem": eco}


def rel2(eco, pkg, ver, day=0, status=201):
    r = P("/releases", dict(E(eco), package=pkg, version=ver, day=day), FEED); st(r, status); return r


def adv2(aid, eco, pkg, ranges, sev=50, lik=100, day=0, status=201):
    r = P("/advisories", dict(E(eco), advisory_id=aid, package=pkg, ranges=ranges, severity=sev, likelihood=lik, day=day), FEED); st(r, status); return r


def scan2(dep, entries, day=0, status=200):
    pk = [dict(E(e), package=p, version=v) for e, p, v in entries]
    r = P(f"/deployments/{dep}/scans", {"day": day, "packages": pk}, SCAN); st(r, status); return r


def yank(eco, pkg, ver, day=0, status=200, tok=FEED):
    r = P("/yanks", dict(E(eco), package=pkg, version=ver, day=day), tok); st(r, status); return r


def freeze(dep, frm, until, day, tok=OPS, status=201):
    r = P("/freezes", {"deployment_id": dep, "from": frm, "until": until, "day": day}, tok); st(r, status); return r


def exps(**q):
    return allexp(**q)


def dep(d, tok=OPS):
    r = G(f"/deployments/{d}", tok); st(r, 200); return r.j["deployment"]


def plan2(day, slots, status=201):
    r = P("/plans", {"day": day, "slots": slots}, OPS); st(r, status); return r.j["plan"]["upgrades"] if status == 201 else r


def many(n, windows=None):
    return [{"deployment_id": f"e{i:02d}", "team_id": "t1", "criticality": 1 + i % 5, "windows": windows or [0, 1, 2, 3, 4, 5, 6]} for i in range(n)]


# ------------------------------------------------------------------ ecosystems
@check("eco.default_plain_and_shapes", "Ecosystems: without ecosystem the package is in plain; every record carries ecosystem beside the package")
def _():
    setup(extra_deps=many(1))
    r = rel2(None, "libz", "1.0.0"); eq(r.j, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}})
    r = rel2("plain", "libz", "1.2.0"); eq(r.j["release"]["ecosystem"], "plain")
    r = rel2("heron", "libz", "2.0"); eq(r.j, {"release": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}})
    rel2("heron", "libz", "1.9")
    r = adv2("A1", None, "libz", [rng("1.0.0", "1.2.0")])
    eq(r.j["advisory"], {"advisory_id": "A1", "ecosystem": "plain", "package": "libz", "ranges": [rng("1.0.0", "1.2.0")], "severity": 50,
                         "likelihood": 100, "published_day": 0, "exploited_day": None})
    r = adv2("A2", "heron", "libz", [rng(None, "2.0")])
    eq(r.j["advisory"]["ecosystem"], "heron"); eq(G("/advisories/A2").j["advisory"]["ecosystem"], "heron"); eq(G("/advisories/A1").j["advisory"]["ecosystem"], "plain")
    r = scan2("d1", [(None, "libz", "1.0.0"), ("heron", "libz", "1.9")], 1)
    eq(r.j["deployment"]["packages"], [{"ecosystem": "heron", "package": "libz", "version": "1.9"}, {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
    eq(dep("d1")["packages"], r.j["deployment"]["packages"])
    ex = exps()
    eq(ex, [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz", "version": "1.0.0", "opened_day": 1, "fix_by": 91, "exploited": False, "overdue": False},
            {"deployment_id": "d1", "advisory_id": "A2", "ecosystem": "heron", "package": "libz", "version": "1.9", "opened_day": 1, "fix_by": 91, "exploited": False, "overdue": False}])
    rel2("plain", "libz", "1.3.0", day=1)
    u = plan2(7, 5)
    ok(all(set(x) == {"deployment_id", "ecosystem", "package", "version"} for x in u), str(u))
    ok({(x["ecosystem"], x["package"]) for x in u} == {("plain", "libz"), ("heron", "libz")} and {x["version"] for x in u if x["ecosystem"] == "plain"} <= {"1.2.0", "1.3.0"}
       and [x["version"] for x in u if x["ecosystem"] == "heron"] == ["2.0"], str(u))


@check("eco.invalid_values", "Ecosystems: any other ecosystem value is 422 validation_failed")
def _():
    setup()
    rel2("heron", "libz", "1.0")
    bad = []
    for v in ("npm", "Plain", "WREN", "", " plain", "plain ", "heron\n", 5, True, [], {}, ["heron"], "crane,wren"):
        for label, path, tok, body in (
            ("release", "/releases", FEED, {"ecosystem": v, "package": "x", "version": "1.0.0", "day": 0}),
            ("advisory", "/advisories", FEED, {"advisory_id": "Q1", "ecosystem": v, "package": "x", "ranges": [rng()], "severity": 1, "likelihood": 1, "day": 0}),
            ("scan", "/deployments/d1/scans", SCAN, {"day": 0, "packages": [{"ecosystem": v, "package": "libz", "version": "1.0"}]}),
            ("yank", "/yanks", FEED, {"ecosystem": v, "package": "libz", "version": "1.0", "day": 0}),
        ):
            r = P(path, body, tok)
            if r.s != 422 or r.code != "validation_failed": bad.append((label, v, r.s))
        if isinstance(v, str) and v != "":
            r = G("/exposures?ecosystem=" + v.replace(" ", "%20").replace("\n", "%0A").replace(",", "%2C"))
            if r.s != 422: bad.append(("query", v, r.s))
    ok(not bad, f"accepted: {bad[:15]}")
    eq(summary()["day"], 0, "422s raised the day")
    r = P("/releases", {"ecosystem": None, "package": "x", "version": "1.0.0", "day": 0}, FEED)
    ok(r.s in (201, 422), "null ecosystem")


@check("eco.packages_are_distinct", "Ecosystems: a package is its ecosystem and name together; each has its own releases and advisories")
def _():
    setup(extra_deps=many(1))
    rel2("wren", "libz", "1.0.0"); rel2("crane", "libz", "1.0.0"); rel2("plain", "libz", "1.0.0"); rel2("heron", "libz", "1.0")
    rel2("wren", "libz", "1.0.0", status=409); eq(P("/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, FEED).code, "already_released")
    eq(P("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED).code, "already_released")
    adv2("AW", "wren", "libz", [rng(None, "2.0.0")], 80)
    scan2("d1", [("crane", "libz", "1.0.0"), ("plain", "libz", "1.0.0")], 1)
    eq(exps(), [], "wren advisory must not hit crane/plain libz")
    scan2("d1", [("crane", "libz", "1.0.0"), ("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0")], 2)
    eq([(e["ecosystem"], e["advisory_id"]) for e in exps()], [("wren", "AW")])
    st(scan2("d1", [("wren", "libz", "9.0.0")], 3, status=409), 409, "unknown_release") if False else None
    r = P("/deployments/d1/scans", {"day": 3, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.1"}]}, SCAN); st(r, 409, "unknown_release")
    r = P("/deployments/d1/scans", {"day": 3, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"}]}, SCAN); st(r, 200)   # heron 1.0.0 == 1.0
    r = P("/deployments/d1/scans", {"day": 3, "packages": [{"ecosystem": "crane", "package": "zzz", "version": "1.0.0"}]}, SCAN); st(r, 409, "unknown_release")
    # an advisory for a package with no release in that ecosystem is fine
    adv2("AN", "crane", "nothing-yet", [rng()], day=3)


@check("eco.package_order", "Ecosystems: a deployment's packages are in order of ecosystem name, then package name")
def _():
    setup()
    items = [("wren", "a"), ("plain", "b"), ("crane", "z"), ("heron", "m"), ("plain", "a"), ("crane", "a0"), ("crane", "a-b"), ("heron", "libz"), ("wren", "Zeta" .lower())]
    for e, p in items:
        rel2(e, p, "1.0.0" if e in ("plain", "wren") else "1.0")
    r = scan2("d1", [(e, p, "1.0.0" if e in ("plain", "wren") else "1.0") for e, p in items], 1)
    want = sorted(set(items))
    eq([(x["ecosystem"], x["package"]) for x in r.j["deployment"]["packages"]], want)
    eq([(x["ecosystem"], x["package"]) for x in dep("d1")["packages"]], want)
    eq([(x["ecosystem"], x["package"]) for x in dep("d1", T1)["packages"]], want)


@check("eco.scan_duplicates", "Ecosystems: the same package twice in a scan is 422 (default plain counts); the same name in two ecosystems is not a duplicate")
def _():
    setup()
    rel2("plain", "libz", "1.0.0"); rel2("wren", "libz", "1.0.0")
    for entries in ([(None, "libz", "1.0.0"), ("plain", "libz", "1.0.0")], [("wren", "libz", "1.0.0"), ("wren", "libz", "1.0.0+x")]):
        scan2("d1", entries, 1, status=422)
    scan2("d1", [(None, "libz", "1.0.0"), ("wren", "libz", "1.0.0")], 1)
    eq(len(dep("d1")["packages"]), 2)


@check("eco.exposures_filter", "Ecosystems: GET /exposures?ecosystem= returns only that ecosystem's exposures; other values 422")
def _():
    setup(extra_deps=many(2))
    for e in ECOS:
        rel2(e, "libz", "1.0.0" if e in ("plain", "wren") else "1.0")
        adv2(f"A-{e}", e, "libz", [rng()], 50)
    for d in ("d1", "e01", "d3"):
        scan2(d, [(e, "libz", "1.0.0" if e in ("plain", "wren") else "1.0") for e in ECOS], 1)
    allx = exps(); eq(len(allx), 12)
    for e in ECOS:
        part = exps(ecosystem=e)
        eq([(x["deployment_id"], x["advisory_id"]) for x in part], [(x["deployment_id"], x["advisory_id"]) for x in allx if x["ecosystem"] == e], e)
        eq(len(part), 3)
        r = exposures(ecosystem=e, limit=2); eq((len(r.j["exposures"]), r.j["has_more"]), (2, True))
        r2 = exposures(ecosystem=e, limit=2, after=f'{r.j["exposures"][-1]["deployment_id"]}/{r.j["exposures"][-1]["advisory_id"]}'); eq((len(r2.j["exposures"]), r2.j["has_more"]), (1, False))
        r = exposures(ecosystem=e, deployment_id="d1"); eq(len(r.j["exposures"]), 1)
        r = exposures(T1, ecosystem=e); eq(sorted({x["deployment_id"] for x in r.j["exposures"]}), ["d1", "e01"])
    for bad in ("npm", "Plain", "WREN", "plain,wren", "x"):
        st(G("/exposures?ecosystem=" + bad), 422, "validation_failed", bad)
    st(G("/exposures?ecosystem=heron&limit=0"), 422)
    st(G("/exposures?ecosystem=heron&deployment_id=nope"), 404)


@check("eco.exposures_empty_filter", "Ecosystems: ecosystem= with an empty value (dashboard 'every ecosystem')", soft=True)
def _():
    setup(); rel2("plain", "libz", "1.0.0")
    r = G("/exposures?ecosystem="); ok(r.s in (200, 422), str(r))


# ------------------------------------------------------------------ versions
def valid_invalid(eco):
    setup(extra_deps=many(1))
    for i, v in enumerate(V.VALID[eco]):
        r = rel2(eco, f"v{i}", v); eq(r.j["release"]["version"], v, "release text as written")
        eq(r.j["release"]["ecosystem"], eco)
    bad = []
    rel2(eco, "base", V.VALID[eco][0])
    for v in V.INVALID[eco]:
        for label, path, tok, body in (
            ("release", "/releases", FEED, dict(E(eco), package="vx", version=v, day=0)),
            ("scan", "/deployments/d1/scans", SCAN, {"day": 0, "packages": [dict(E(eco), package="base", version=v)]}),
            ("range-introduced", "/advisories", FEED, dict(E(eco), advisory_id="IX", package="base", ranges=[rng(v, None)], severity=1, likelihood=1, day=0)),
            ("range-fixed", "/advisories", FEED, dict(E(eco), advisory_id="IX", package="base", ranges=[rng(None, v)], severity=1, likelihood=1, day=0)),
            ("yank", "/yanks", FEED, dict(E(eco), package="base", version=v, day=0)),
        ):
            r = P(path, body, tok)
            if r.s != 422: bad.append((label, v, r.s))
    ok(not bad, f"{eco}: accepted/other: {bad[:12]}")
    eq(summary()["day"], 0)


for _eco in ECOS:
    check(f"ver.grammar_{_eco}", f"Versions: the {_eco} grammar; any other text is 422", False)((lambda e: (lambda: valid_invalid(e)))(_eco))


@check("ver.length_64", "Versions: text longer than 64 characters is 422 (64 is fine)")
def _():
    setup()
    for e in ("wren", "heron", "crane"):
        v = V.exact(e, 64); rel2(e, "long", v)
        r = P("/releases", dict(E(e), package="long2", version=V.exact(e, 65), day=0), FEED); st(r, 422, "validation_failed", e)
        r = P("/advisories", dict(E(e), advisory_id="L" + e, package="long", ranges=[rng(None, V.exact(e, 65))], severity=1, likelihood=1, day=0), FEED); st(r, 422)
        adv2("L" + e, e, "long", [rng(None, v)])


@check("ver.range_bounds_in_advisory_ecosystem", "Versions: a range's bounds are in its advisory's ecosystem; introduced must be older than fixed in that order")
def _():
    setup()
    adv2("H1", "heron", "p", [rng("1!0", "2!0")])
    adv2("W1", "wren", "p", [rng("1.0.0-rc.1", "1.0.0")])
    adv2("C1", "crane", "p", [rng("1:0", None)])
    adv2("P1", None, "p", [rng("1.0.0", "2.0.0")])
    for aid, eco, r_ in (("X1", None, rng("1!0", None)), ("X2", None, rng(None, "1.0.0-rc.1")), ("X3", "heron", rng("1.0.0-rc.1", None)), ("X4", "wren", rng("1!0", None)),
                         ("X5", "wren", rng("2.0", None)), ("X6", "plain", rng("1:0", None)), ("X7", "crane", rng("1!0", None)), ("X8", "heron", rng("1:0", None))):
        adv2(aid, eco, "p", [r_], status=422)
    for aid, eco, r_ in (("Y1", "heron", rng("2.0", "2.0.0")), ("Y2", "heron", rng("1!0", "5.0")), ("Y3", "crane", rng("1.1", "1.1-0")), ("Y4", "crane", rng("1:0", "0:5")),
                         ("Y5", "wren", rng("1.0.0+a", "1.0.0+b")), ("Y6", "wren", rng("1.0.0", "1.0.0-rc.1")), ("Y7", "heron", rng("1.0", "1.0rc1")),
                         ("Y8", "heron", rng("1.0.post1", "1.0")), ("Y9", "crane", rng("1.0", "1.0~"))):
        adv2(aid, eco, "p", [r_], status=422)
    for aid, eco, r_ in (("Z1", "heron", rng("1.0rc1", "1.0")), ("Z2", "crane", rng("1.0~", "1.0")), ("Z3", "wren", rng("1.0.0-rc.1", "1.0.0")), ("Z4", "heron", rng("1.0.dev1", "1.0a0")),
                         ("Z5", "crane", rng("1.01", "1.1-1")), ("Z6", "heron", rng("1.0", "1.0.post0"))):
        adv2(aid, eco, "p", [r_])


def chain_test(eco):
    ch = V.CHAINS[eco]
    setup(extra_deps=many(1))
    for v in ch: rel2(eco, "c", v)
    for i, v in enumerate(ch):
        adv2(f"F{i:02d}", eco, "c", [rng(None, v)])    # exposed while running < v
        adv2(f"I{i:02d}", eco, "c", [rng(v, None)])    # exposed while running >= v
    bad = []
    for j, v in enumerate(ch):
        scan2("d1", [(eco, "c", v)], 1 + j)
        got = {e["advisory_id"] for e in exps()}
        want = {f"F{i:02d}" for i in range(len(ch)) if i > j} | {f"I{i:02d}" for i in range(len(ch)) if i <= j}
        if got != want: bad.append((v, sorted(got ^ want)[:6]))
    ok(not bad, f"{eco}: wrong order at {bad[:6]}")


for _eco in ECOS:
    check(f"ver.order_{_eco}", f"Versions: the {_eco} order (every pair of a strictly ascending chain, via range membership)")((lambda e: (lambda: chain_test(e)))(_eco))


@check("ver.same_version", "Versions: same version means neither is older; already_released, unknown_release, ranges, yank use it")
def _():
    setup(extra_deps=many(1))
    for eco, groups in V.SAME.items():
        for gi, g in enumerate(groups):
            pkg = f"s{gi}"
            r = rel2(eco, pkg, g[0], day=1); eq(r.j["release"]["version"], g[0])
            for other in g[1:]:
                r = P("/releases", dict(E(eco), package=pkg, version=other, day=1), FEED); st(r, 409, "already_released", f"{eco} {g[0]} vs {other}")
            # scanning an equivalent text is not unknown_release, and records the scan text
            for other in g[1:]:
                r = scan2("d1", [(eco, pkg, other)], 1); eq(r.j["deployment"]["packages"], [{"ecosystem": eco, "package": pkg, "version": other}], f"{eco} {other}")
            # an advisory whose fixed bound is the same version: scan of the same version is not exposed
            adv2(f"S-{eco}-{gi}", eco, pkg, [rng(None, g[0])], day=1)
            for other in g:
                scan2("d1", [(eco, pkg, other)], 1)
                eq([e for e in exps() if e["advisory_id"] == f"S-{eco}-{gi}"], [], f"{eco}: {other} is not older than {g[0]}")
            # a yank by an equivalent text names the release as released; second yank (any text) is already_yanked
            r = yank(eco, pkg, g[-1], day=1); eq(r.j["yank"]["version"], g[0], "yank names the release as released")
            for t in g:
                st(P("/yanks", dict(E(eco), package=pkg, version=t, day=1), FEED), 409, "already_yanked", t)


@check("ver.text_as_written", "Versions: records keep a version as the request wrote it (release, ranges, scan, exposure)")
def _():
    setup()
    rel2("heron", "libz", "2.0"); rel2("heron", "libz", "1.0.0.0")
    a = adv2("A1", "heron", "libz", [rng("1.0", "2.0.0")]); eq(a.j["advisory"]["ranges"], [rng("1.0", "2.0.0")])
    eq(G("/advisories/A1").j["advisory"]["ranges"], [rng("1.0", "2.0.0")])
    r = scan2("d1", [("heron", "libz", "1.0.0")], 1); eq(r.j["deployment"]["packages"][0]["version"], "1.0.0")
    eq(exps()[0]["version"], "1.0.0", "exposure shows the latest scan text")
    scan2("d1", [("heron", "libz", "1.0")], 2); eq(exps()[0]["version"], "1.0"); eq(dep("d1")["packages"][0]["version"], "1.0")
    eq(exps()[0]["opened_day"], 1, "a rescan with an equivalent text keeps the exposure open")
    u = plan2(7, 3)
    eq(u, [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.0"}], "upgrade names the release as released")
    rel2("crane", "x", "1.01", day=7); rel2("wren", "y", "1.0.0+Build.5", day=7)
    adv2("A2", "crane", "x", [rng("1.1", None)], day=7); adv2("A3", "wren", "y", [rng(None, "9.0.0")], day=7)
    scan2("d1", [("crane", "x", "1.1-0"), ("wren", "y", "1.0.0+other")], 8)
    ex = {e["advisory_id"]: e for e in exps()}
    eq(ex["A2"]["version"], "1.1-0"); eq(ex["A3"]["version"], "1.0.0+other")


# ------------------------------------------------------------------ yanks
@check("yank.basic", "Yanks: 200 {yank} naming the release as released; 409 unknown_release; 409 already_yanked; feed only; Idempotency-Key")
def _():
    setup()
    rel2("heron", "libz", "2.0"); rel2(None, "libz", "1.0.0")
    r = P("/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 9}, FEED); st(r, 200)
    eq(r.j, {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}})
    st(P("/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}, FEED), 409, "already_yanked")
    st(P("/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0.0", "day": 10}, FEED), 409, "already_yanked")
    r = P("/yanks", {"package": "libz", "version": "1.0.0", "day": 9}, FEED); st(r, 200)
    eq(r.j, {"yank": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 9}})
    st(P("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 9}, FEED), 409, "unknown_release")
    st(P("/yanks", {"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 9}, FEED), 409, "unknown_release")
    st(P("/yanks", {"package": "ghost", "version": "1.0.0", "day": 9}, FEED), 409, "unknown_release")
    for tok in (SCAN, OPS, T1):
        st(P("/yanks", {"package": "libz", "version": "1.0.0", "day": 9}, tok), 403, "forbidden")
    st(P("/yanks", {"package": "libz", "version": "1.0.0", "day": 9}, "nope"), 401)
    st(P("/yanks", {"package": "libz", "version": "1.0.0", "day": 9}, FEED, key=None), 422, "validation_failed")
    for b in ({"package": "libz", "day": 9}, {"version": "1.0.0", "day": 9}, {"package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0", "day": 9, "x": 1},
              {"package": "libz", "version": "bad", "day": 9}, {"package": "libz", "version": 1, "day": 9}, {"package": "BAD", "version": "1.0.0", "day": 9}):
        st(P("/yanks", b, FEED), 422, "validation_failed", str(b))
    st(P("/yanks", {"package": "libz", "version": "1.0.0", "day": 3}, FEED), 409, "already_yanked") if False else None
    eq(summary()["day"], 9)


@check("yank.idempotent_and_stale", "Yanks: Idempotency-Key replay incl. refusals; stale_time; day rises only with 200")
def _():
    setup()
    rel2("wren", "libz", "1.0.0"); rel2("wren", "libz", "1.1.0")
    r1 = P("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 5}, FEED, key="y1"); st(r1, 200)
    r2 = P("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 5}, FEED, key="y1"); eq((r2.s, r2.j), (r1.s, r1.j))
    st(P("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 5}, FEED, key="y1"), 409, "idempotency_key_reuse")
    r3 = P("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 6}, FEED, key="y2"); st(r3, 409, "already_yanked")
    eq(summary()["day"], 5, "refusal must not raise the day")
    rel2("wren", "x", "1.0.0", day=20)
    st(P("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 6}, FEED), 409, "stale_time")
    r4 = P("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 6}, FEED, key="y2"); eq((r4.s, r4.j), (r3.s, r3.j))
    st(P("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 20}, FEED), 200)
    eq(summary()["day"], 20)


@check("yank.plan_excludes", "Yanks: from the yank on no plan upgrades to the yanked release; a scan may still report one")
def _():
    setup()
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"): rel2("wren", "libz", v)
    adv2("A1", "wren", "libz", [rng(None, "1.1.0")], 80)
    scan2("d3", [("wren", "libz", "1.0.0")], 1)
    yank("wren", "libz", "1.1.0", day=2)
    u = plan2(3, 5); ok(len(u) == 1 and u[0]["deployment_id"] == "d3" and u[0]["version"] in ("1.2.0", "1.3.0"), f"yanked 1.1.0 must not be chosen: {u}")
    yank("wren", "libz", "1.2.0", day=3); yank("wren", "libz", "1.3.0", day=3)
    eq(plan2(4, 5), [], "everything newer is yanked")
    r = scan2("d3", [("wren", "libz", "1.1.0")], 5)             # a scan may still report a yanked release
    eq(r.j["deployment"]["packages"][0]["version"], "1.1.0")
    eq(exps(), [], "1.1.0 is outside [None,1.1.0)")
    scan2("d3", [("wren", "libz", "1.0.0")], 5)
    eq(plan2(6, 5), [])
    rel2("wren", "libz", "1.4.0", day=7)
    eq(plan2(8, 5), [{"deployment_id": "d3", "ecosystem": "wren", "package": "libz", "version": "1.4.0"}])


@check("yank.before_yank_plan_unchanged", "Yanks: only from the yank on; an earlier plan is unaffected; yank in another ecosystem is unrelated")
def _():
    setup()
    for e in ("wren", "crane"):
        for v in ("1.0.0", "1.1.0") if e == "wren" else ("1.0", "1.1"): rel2(e, "libz", v)
    adv2("AW", "wren", "libz", [rng(None, "1.1.0")], 80); adv2("AC", "crane", "libz", [rng(None, "1.1")], 80)
    scan2("d3", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0")], 1)
    p1 = plan2(2, 9); eq(len(p1), 2)
    yank("wren", "libz", "1.1.0", day=3)
    p2 = plan2(3, 9); eq(p2, [{"deployment_id": "d3", "ecosystem": "crane", "package": "libz", "version": "1.1"}])
    eq(plan2(2, 9, status=409).code, "stale_time")


# ------------------------------------------------------------------ freezes
@check("freeze.basic", "Freezes: 201 {freeze}; from >= day, until >= from else 422; 404 unknown/other team's; team own and ops; Idempotency-Key")
def _():
    setup()
    r = P("/freezes", {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}, OPS); st(r, 201)
    eq(r.j, {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}})
    st(P("/freezes", {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}, T1), 201)
    freeze("d1", 10, 10, 10); freeze("d1", 11, 11, 10, tok=T1)
    st(P("/freezes", {"deployment_id": "d3", "from": 12, "until": 15, "day": 10}, T1), 404, "not_found")
    st(P("/freezes", {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}, T2), 404, "not_found")
    st(P("/freezes", {"deployment_id": "nope", "from": 12, "until": 15, "day": 10}, OPS), 404, "not_found")
    st(P("/freezes", {"deployment_id": "nope", "from": 12, "until": 15, "day": 10}, T1), 404, "not_found")
    for tok in (FEED, SCAN):
        st(P("/freezes", {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}, tok), 403, "forbidden")
    st(P("/freezes", {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}, None), 401)
    for b in ({"deployment_id": "d1", "from": 9, "until": 15, "day": 10}, {"deployment_id": "d1", "from": 12, "until": 11, "day": 10},
              {"deployment_id": "d1", "from": -1, "until": 5, "day": 0 if False else 10}, {"deployment_id": "d1", "from": "12", "until": 15, "day": 10},
              {"deployment_id": "d1", "from": 12.5, "until": 15, "day": 10}, {"deployment_id": "d1", "until": 15, "day": 10}, {"deployment_id": "d1", "from": 12, "day": 10},
              {"from": 12, "until": 15, "day": 10}, {"deployment_id": 5, "from": 12, "until": 15, "day": 10}, {"deployment_id": "d1", "from": 12, "until": 15},
              {"deployment_id": "d1", "from": 12, "until": 15, "day": 10, "extra": 1}, {"deployment_id": "d1", "from": None, "until": 15, "day": 10}, {"deployment_id": "d1", "from": 12, "until": 15, "day": -1}):
        st(P("/freezes", b, OPS), 422, "validation_failed", str(b))
    st(P("/freezes", {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}, OPS, key=None), 422, "validation_failed")
    r1 = P("/freezes", {"deployment_id": "d2", "from": 20, "until": 30, "day": 12}, OPS, key="fz1"); st(r1, 201)
    r2 = P("/freezes", {"deployment_id": "d2", "from": 20, "until": 30, "day": 12}, OPS, key="fz1"); eq((r2.s, r2.j), (r1.s, r1.j))
    st(P("/freezes", {"deployment_id": "d2", "from": 21, "until": 30, "day": 12}, OPS, key="fz1"), 409, "idempotency_key_reuse")
    st(P("/freezes", {"deployment_id": "d2", "from": 21, "until": 30, "day": 11}, OPS), 409, "stale_time")
    eq(summary()["day"], 12)
    st(P("/freezes", {"deployment_id": "nope", "from": 99, "until": 99, "day": 99}, OPS), 404); eq(summary()["day"], 12, "404 must not raise the day")


@check("freeze.plan_effect", "Freezes: frozen on every day from..until (inclusive) of each of its freezes; a plan has no upgrade of it whatever its windows")
def _():
    setup()
    for v in ("1.0.0", "1.2.0"): rel2("wren", "libz", v)
    adv2("A1", "wren", "libz", [rng(None, "1.2.0")], 60)
    scan2("d3", [("wren", "libz", "1.0.0")], 1)           # d3: windows every day
    freeze("d3", 5, 7, 2); freeze("d3", 10, 10, 2); freeze("d3", 20, 22, 3, tok=T2)
    ups = {}
    for d in (3, 4, 5, 6, 7, 8, 9, 10, 11, 20, 21, 22, 23):
        ups[d] = len(plan2(d, 3))
    eq({d for d, n in ups.items() if n == 0}, {5, 6, 7, 10, 20, 21, 22}, str(ups))
    eq({d for d, n in ups.items() if n == 1}, {3, 4, 8, 9, 11, 23}, str(ups))


@check("freeze.rule4", "Freezes: a frozen deployment's upgrade is not allowed, so it does not force a plan to fill slots")
def _():
    setup(extra_deps=many(3))
    for v in ("1.0.0", "1.2.0"): rel2(None, "libz", v)
    adv2("A1", None, "libz", [rng(None, "1.2.0")], 60)
    for d in ("e00", "e01", "e02"): scan2(d, [(None, "libz", "1.0.0")], 1)
    freeze("e01", 4, 4, 2)
    u = plan2(4, 10); eq(sorted(x["deployment_id"] for x in u), ["e00", "e02"])
    u = plan2(5, 10); eq(sorted(x["deployment_id"] for x in u), ["e00", "e01", "e02"])


# ------------------------------------------------------------------ shared slots
def slots_used(ups):
    plain = sum(1 for u in ups if u["ecosystem"] == "plain")
    groups = {(u["ecosystem"], u["package"], u["version"]) for u in ups if u["ecosystem"] != "plain"}
    return plain + len(groups)


@check("slots.shared_nonplain", "Plans: upgrades of one wren/heron/crane package to the same version share one slot; rule 4 counts slots")
def _():
    setup(extra_deps=many(4))
    for e in ("heron", "wren", "crane"):
        v0, v1 = {"heron": ("1.0", "2.0"), "wren": ("1.0.0", "2.0.0"), "crane": ("1.0", "2.0")}[e]
        base = {"heron": 1, "wren": 40, "crane": 80}[e]
        rel2(e, "libz", v0, day=base - 1); rel2(e, "libz", v1, day=base - 1); adv2(f"A-{e}", e, "libz", [rng(None, v1)], 50, day=base - 1)
        for d in ("d3", "e00", "e01"): scan2(d, [(e, "libz", v0)], base)
        u = plan2(base + 1, 2)
        eq(len(u), 3, f"{e}: one slot for three deployments, slots=2: used<slots so nothing may be left out: {u}")
        eq(slots_used(u), 1)
        for d in ("d3", "e00", "e01"): scan2(d, [(e, "libz", v1)], base + 5)    # carried out


@check("slots.plain_own_slot", "Plans: each upgrade of a plain package takes a slot of its own")
def _():
    setup(extra_deps=many(4))
    for v in ("1.0.0", "1.2.0"): rel2(None, "libz", v)
    adv2("A1", None, "libz", [rng(None, "1.2.0")], 50)
    for d in ("d3", "e00", "e01", "e02"): scan2(d, [(None, "libz", "1.0.0")], 1)
    for i, s in enumerate((0, 1, 2, 3, 4, 10)):
        u = plan2(2 + i, s); eq(len(u), min(s, 4), f"slots {s}")


@check("slots.mixed_counting", "Plans: heron libz->2.0 on three deployments is one slot, heron libz->2.1 a second, crane libz->2.0 a third")
def _():
    setup(extra_deps=many(6))
    rel2("heron", "libz", "1.0"); rel2("heron", "libz", "2.0"); rel2("heron", "libz", "2.1"); rel2("crane", "libz", "1.0"); rel2("crane", "libz", "2.0")
    adv2("AH", "heron", "libz", [rng(None, "2.0")]); adv2("AH2", "heron", "libz", [rng(None, "2.1")], 10); adv2("AC", "crane", "libz", [rng(None, "2.0")])
    rel2("heron", "zlib", "1.0"); rel2("heron", "zlib", "2.1"); adv2("AZ", "heron", "zlib", [rng(None, "2.1")])
    for d in ("d3", "e00", "e01"): scan2(d, [("heron", "libz", "1.0")], 1)
    scan2("e02", [("heron", "zlib", "1.0")], 1)         # heron zlib -> 2.1: its own package, its own slot
    scan2("e03", [("crane", "libz", "1.0")], 1)
    # d3,e00,e01 can reach 2.0 (closes AH) or 2.1 (closes AH and AH2); e02 zlib 2.1; e03 crane 2.0
    for s in (1, 2, 3, 4, 5):
        ups = plan2(2 + s, s)
        ok(slots_used(ups) <= s, f"slots {s}: used {slots_used(ups)} {ups}")
        # rule 4: used < slots only when nothing further closes: with s >= 3 every closable pair must be in the plan
        if slots_used(ups) < s:
            eq(len({u["deployment_id"] for u in ups}), 5, f"slots {s}")
        for d in ("d3", "e00", "e01"): scan2(d, [("heron", "libz", "1.0")], 2 + s)
        scan2("e02", [("heron", "zlib", "1.0")], 2 + s); scan2("e03", [("crane", "libz", "1.0")], 2 + s)


@check("slots.sharing_reaches_all", "Plans: with spare slots a shared upgrade covers every deployment that can take it (rule 4 counts slots, not upgrades)")
def _():
    setup(extra_deps=many(30))
    rel2("heron", "libz", "1.0"); rel2("heron", "libz", "2.0"); adv2("A1", "heron", "libz", [rng(None, "2.0")])
    ds = ["d1", "d3"] + [f"e{i:02d}" for i in range(30)]
    for d in ds: scan2(d, [("heron", "libz", "1.0")], 1)
    u = plan2(7, 2)           # d1's windows [0,3]: 7 mod 7 = 0
    eq(len(u), len(ds), "all 32 deployments share one slot")
    eq(slots_used(u), 1)
    eq(len({x["deployment_id"] for x in u}), len(ds))


@check("slots.zero", "Plans: slots=0 takes no slots, no upgrades even for shared")
def _():
    setup(); rel2("heron", "libz", "1.0"); rel2("heron", "libz", "2.0"); adv2("A1", "heron", "libz", [rng(None, "2.0")]); scan2("d3", [("heron", "libz", "1.0")], 1)
    eq(plan2(2, 0), [])


@check("val.nonstring_values_everywhere", "Versions: text that is not a version (any JSON type) is 422, never a server error")
def _():
    setup()
    for e in ECOS: rel2(e, "base", V.VALID[e][0])
    bad = []
    for e in ECOS:
        for v in ([], {}, ["1.0.0"], {"a": 1}, 5, 1.5, None, True, False):
            for label, path, tok, body in (
                ("release", "/releases", FEED, dict(E(e), package="n", version=v, day=0)),
                ("scan", "/deployments/d1/scans", SCAN, {"day": 0, "packages": [dict(E(e), package="base", version=v)]}),
                ("range-i", "/advisories", FEED, dict(E(e), advisory_id="NV", package="base", ranges=[rng(v, None)], severity=1, likelihood=1, day=0)),
                ("range-f", "/advisories", FEED, dict(E(e), advisory_id="NV", package="base", ranges=[rng(None, v)], severity=1, likelihood=1, day=0)),
                ("yank", "/yanks", FEED, dict(E(e), package="base", version=v, day=0)),
                ("pkg", "/releases", FEED, dict(E(e), package=v, version=V.VALID[e][0], day=0)),
            ):
                r = P(path, body, tok)
                if label.startswith("range") and v is None and r.s in (201, 409): continue      # null is a legal bound
                if r.s != 422 and not (label == "range-i" and v is None):
                    bad.append((e, label, repr(v), r.s))
    ok(not bad, f"{len(bad)} not 422: {bad[:10]}")
    for tok_body in ({"deployment_id": ["d1"], "from": 5, "until": 6, "day": 1}, {"deployment_id": {"a": 1}, "from": 5, "until": 6, "day": 1}):
        st(P("/freezes", tok_body, OPS), 422, "validation_failed")
    st(P("/advisories/%5B%5D/exploited", {"day": 1}, FEED), 404)
