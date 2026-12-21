"""S2-T6 re-read gap checks (lead's items 1-5). Written from the stage-2 text only."""
from s2_checks import *   # check, REG, helpers
import s2_versions as V


@check("gap1.same_version_lead_examples", "Versions: same version, other text -> 409 already_released (wren 1.0.0+a/+b, heron 2.0/2.0.0, crane 1.01/1.1 and 0:1.1-0/1.1), both orders; yank text as released; second yank other text 409; scan other text accepted and kept")
def _():
    setup(extra_deps=many(1))
    pairs = [("wren", "1.0.0+b", "1.0.0+a"), ("wren", "1.0.0+a", "1.0.0+b"), ("heron", "2.0", "2.0.0"), ("heron", "2.0.0", "2.0"),
             ("crane", "1.1", "1.01"), ("crane", "1.01", "1.1"), ("crane", "1.1", "0:1.1-0"), ("crane", "0:1.1-0", "1.1")]
    for i, (eco, first, second) in enumerate(pairs):
        pkg = f"q{i}"
        r = rel2(eco, pkg, first, day=1); eq(r.j["release"]["version"], first)
        st(P("/releases", dict(E(eco), package=pkg, version=second, day=1), FEED), 409, "already_released", f"{eco} {first} vs {second}")
        # the second text is not a different release: the yank names the first, a second yank in other text is already_yanked
        r = yank(eco, pkg, second, day=1); eq(r.j["yank"]["version"], first, f"{eco}: yank {second} must name the release as released ({first})")
        st(P("/yanks", dict(E(eco), package=pkg, version=first, day=1), FEED), 409, "already_yanked")
        st(P("/yanks", dict(E(eco), package=pkg, version=second, day=1), FEED), 409, "already_yanked")
    # scan in the other text: accepted, scan's text kept in the deployment and in the exposure
    for i, (eco, first, second) in enumerate(pairs[::2]):
        pkg = f"s{i}"
        rel2(eco, pkg, first, day=2)
        adv2(f"SA{i}", eco, pkg, [rng(first, None)], day=2)
        r = scan2("d1", [(eco, pkg, second)], 2)
        got = [p for p in dep("d1")["packages"] if p["package"] == pkg]
        eq(got, [{"ecosystem": eco, "package": pkg, "version": second}], "deployment keeps the scan text")
        ex = [e for e in exps() if e["advisory_id"] == f"SA{i}"]
        eq([e["version"] for e in ex], [second], "exposure keeps the scan text")


@check("gap2.range_bounds_same_and_foreign", "Versions: with both bounds, introduced must be older than fixed in the advisory ecosystem's order (same version in other text is 422); a bound in another ecosystem's grammar is 422")
def _():
    setup()
    n = 0
    for eco, groups in V.SAME.items():
        for g in groups:
            for a in g:
                for b in g:
                    n += 1
                    adv2(f"S{n}", eco, "p", [rng(a, b)], status=422)
            adv2(f"OK{n}", eco, "p", [rng(g[0], None)]); n += 1       # one bound is fine
            adv2(f"OK{n}", eco, "p", [rng(None, g[0])]); n += 1
    # older > newer in each ecosystem's order
    for eco in ("wren", "heron", "crane"):
        ch = V.CHAINS[eco]
        for i in range(0, len(ch) - 1, 3):
            n += 1; adv2(f"R{n}", eco, "p", [rng(ch[i + 1], ch[i])], status=422)
            n += 1; adv2(f"U{n}", eco, "p", [rng(ch[i], ch[i + 1])])
    # a range of a list with one bad range is 422 for the whole advisory
    adv2("L1", "heron", "p", [rng("1.0", "2.0"), rng("3.0", "3.0.0")], status=422)
    eq(G("/advisories/L1").s, 404)
    # grammar of another ecosystem, in each bound
    for eco in ECOS:
        for other in ECOS:
            if other == eco: continue
            foreign = [v for v in V.VALID[other] if not V.valid(eco, v)][:6]
            ok(foreign or other == "plain", f"no foreign sample {eco}/{other}")   # plain text is valid wren
            for v in foreign:
                n += 1; adv2(f"FI{n}", eco, "p", [rng(v, None)], status=422)
                n += 1; adv2(f"FF{n}", eco, "p", [rng(None, v)], status=422)


@check("gap3.plan_never_same_version", "Plans: an upgrade goes to a released version that is newer; the same version in other text is not newer; the upgrade names the release as released")
def _():
    setup(extra_deps=many(1))
    cases = {"wren": ("1.0.0", "1.0.0+x", "1.5.0"), "heron": ("2.0", "2.0.0.0", "2.1.0"), "crane": ("1.1", "1.01", "1.2-0")}
    for k, (eco, (rel_text, run_text, newer)) in enumerate(cases.items()):
        pkg = f"p{k}"
        rel2(eco, pkg, rel_text, day=1)
        adv2(f"A{k}", eco, pkg, [rng(None, newer)], 90, day=1)       # runs below `newer`: exposed
    scan2("d3", [(eco, f"p{k}", c[1]) for k, (eco, c) in enumerate(cases.items())], 1)
    ups = plan2(2, 10); eq(ups, [], "no newer release exists: same version in other text must not be planned")
    for k, (eco, (rel_text, run_text, newer)) in enumerate(cases.items()):
        rel2(eco, f"p{k}", newer, day=3)
    ups = plan2(3, 10)
    eq(sorted((u["ecosystem"], u["package"], u["version"]) for u in ups), sorted((e, f"p{k}", c[2]) for k, (e, c) in enumerate(cases.items())), "upgrade names the release text")
    # a release as written is what the upgrade shows even when the deployment's text differs, and a yanked newer release leaves nothing
    rel2("heron", "y", "1.0", day=4); rel2("heron", "y", "1.5.0", day=4); adv2("AY", "heron", "y", [rng(None, "1.5")], 90, day=4)
    scan2("d3", [("heron", "y", "1.0.0")], 4)
    yank("heron", "y", "1.5", day=4)
    eq([u for u in plan2(4, 10) if u["package"] == "y"], [], "yanked: nothing newer left")


@check("gap4.freeze_overlap_and_team", "Freezes: overlapping and multiple freezes; frozen on from and until days; team own with keys -> 201; ops any -> 201; stale day")
def _():
    setup()
    for v in ("1.0.0", "1.2.0"): rel2("heron", "libz", v.rsplit(".0", 1)[0] if False else v)
    adv2("A1", "heron", "libz", [rng(None, "1.2.0")], 60)
    scan2("d3", [("heron", "libz", "1.0.0")], 1)
    for a, b, d, tok in ((5, 8, 2, OPS), (7, 10, 2, T2), (15, 15, 3, OPS), (14, 16, 3, T2), (30, 40, 3, T2), (35, 36, 3, OPS), (50, 50, 3, T2), (51, 51, 3, OPS)):
        freeze("d3", a, b, d, tok=tok)
    frozen = set(range(5, 11)) | set(range(14, 17)) | set(range(30, 41)) | {50, 51}
    got = {}
    for d in list(range(3, 12)) + list(range(13, 18)) + [29, 30, 40, 41, 49, 50, 51, 52]:
        got[d] = len(plan2(d, 3)) == 0
    eq({d for d, z in got.items() if z}, {d for d in got if d in frozen}, str(got))
    # team keys: own deployment 201 with replay, other team's 404; ops any
    r1 = P("/freezes", {"deployment_id": "d1", "from": 60, "until": 61, "day": 60}, T1, key="tk1"); st(r1, 201)
    r2 = P("/freezes", {"deployment_id": "d1", "from": 60, "until": 61, "day": 60}, T1, key="tk1"); eq((r2.s, r2.t), (r1.s, r1.t))
    st(P("/freezes", {"deployment_id": "d1", "from": 62, "until": 62, "day": 60}, T2), 404, "not_found")
    st(P("/freezes", {"deployment_id": "d3", "from": 62, "until": 62, "day": 60}, OPS), 201)
    st(P("/freezes", {"deployment_id": "d3", "from": 62, "until": 62, "day": 59}, OPS), 409, "stale_time")
    st(P("/freezes", {"deployment_id": "d3", "from": 62, "until": 62, "day": 59}, T2), 409, "stale_time")
    eq(summary()["day"], 60)


@check("gap5.exposures_ecosystem_paging", "Ecosystems: GET /exposures ecosystem with deployment_id, limit and after pages correctly; ecosystem= (empty) and PLAIN are 422")
def _():
    setup(extra_deps=many(12))
    for e in ("heron", "crane"):
        rel2(e, "libz", "1.0")
        for i in range(4): adv2(f"{e[0]}{i}", e, "libz", [rng()], 20 + i)
    rel2(None, "libz", "1.0.0"); adv2("P1", None, "libz", [rng()], 30)
    for d in [f"e{i:02d}" for i in range(12)]:
        scan2(d, [("heron", "libz", "1.0"), ("crane", "libz", "1.0"), (None, "libz", "1.0.0")], 1)
    for eco, per in (("heron", 4), ("crane", 4), ("plain", 1)):
        want = [(x["deployment_id"], x["advisory_id"]) for x in exps() if x["ecosystem"] == eco]
        eq(len(want), 12 * per)
        for lim in (1, 5, 7, 500):
            seen, after, pages = [], None, 0
            while True:
                q = dict(ecosystem=eco, limit=lim)
                if after: q["after"] = after
                r = exposures(**q); st(r, 200)
                rows = r.j["exposures"]; ok(len(rows) <= lim); seen += [(x["deployment_id"], x["advisory_id"]) for x in rows]; pages += 1
                ok(all(x["ecosystem"] == eco for x in rows))
                if not r.j["has_more"]: break
                after = f'{rows[-1]["deployment_id"]}/{rows[-1]["advisory_id"]}'
                ok(pages < 200)
            eq(seen, want, f"{eco} limit {lim}")
        # with a deployment filter, paging
        seen, after = [], None
        while True:
            q = dict(ecosystem=eco, deployment_id="e03", limit=3)
            if after: q["after"] = after
            r = exposures(**q); st(r, 200); rows = r.j["exposures"]
            seen += [x["advisory_id"] for x in rows]
            if not r.j["has_more"]: break
            after = f'{rows[-1]["deployment_id"]}/{rows[-1]["advisory_id"]}'
        eq(seen, [a for d, a in want if d == "e03"], f"{eco} deployment e03")
        # a team sees only its own, within the ecosystem
        r = exposures(T1, ecosystem=eco, limit=500); st(r, 200)
        ok(all(x["deployment_id"] in ("d1", "d2") or x["deployment_id"] in {d["deployment_id"] for d in many(12) if d["team_id"] == "t1"} for x in r.j["exposures"]))
    for bad in ("", "PLAIN", "Heron", " heron", "heron ", "wren,heron", "all"):
        r = G("/exposures?ecosystem=" + bad.replace(" ", "%20")); st(r, 422, "validation_failed", repr(bad))
        r = G("/exposures?limit=5&ecosystem=" + bad.replace(" ", "%20")); st(r, 422, "validation_failed", repr(bad))
