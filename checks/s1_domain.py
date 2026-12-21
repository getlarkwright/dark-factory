"""Stage 1 checks: scans, changes, exposures, summary, plans, export/import. From the text only."""
import copy, json, random, concurrent.futures as cf
from s1lib import *

REG = []


def check(name, req, soft=False):
    def d(fn):
        REG.append((name, req, soft, fn))
        return fn
    return d


EXPO_KEYS = {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by", "exploited", "overdue"}
DEP_KEYS = {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"}


def gdep(d, tok=OPS):
    r = G(f"/deployments/{d}", tok); st(r, 200); return r.j["deployment"]


# ---------------------------------------------------------------- scans / deployments / changes
@check("scan.basic", "§8 the list replaces everything the deployment runs; empty list means nothing; 200 {deployment}")
def _():
    setup()
    rel("libz", "1.0.0"); rel("libz", "1.2.0"); rel("other", "2.0.0")
    d = gdep("d1")
    eq(d, {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3], "packages": [], "last_scan_day": None})
    r = scan("d1", [("libz", "1.0.0"), ("other", "2.0.0")], day=4)
    eq(set(r.j), {"deployment"}); eq(set(r.j["deployment"]), DEP_KEYS)
    eq(r.j["deployment"]["last_scan_day"], 4)
    eq(r.j["deployment"]["packages"], [{"package": "libz", "version": "1.0.0"}, {"package": "other", "version": "2.0.0"}])
    scan("d1", [("libz", "1.2.0")], day=5)
    eq(gdep("d1")["packages"], [{"package": "libz", "version": "1.2.0"}]); eq(gdep("d1")["last_scan_day"], 5)
    r = scan("d1", [], day=6)
    eq(r.j["deployment"]["packages"], []); eq(r.j["deployment"]["last_scan_day"], 6)
    eq(gdep("d2")["last_scan_day"], None, "other deployment untouched")
    eq(gdep("d1", T1)["packages"], [])


@check("scan.package_order", "§8 packages is in package order (string order)")
def _():
    setup()
    names = ["zeta", "alpha", "a-b", "a0", "a", "9x", "m"]
    for n in names:
        rel(n, "1.0.0")
    r = scan("d1", [(n, "1.0.0") for n in names])
    eq([p["package"] for p in r.j["deployment"]["packages"]], sorted(names))
    eq([p["package"] for p in gdep("d1")["packages"]], ["9x", "a", "a-b", "a0", "alpha", "m", "zeta"])


@check("scan.errors", "§8 duplicate package is 422; unreleased package/version is 409 unknown_release; nothing changes")
def _():
    setup()
    rel("libz", "1.0.0"); rel("libz", "1.2.0")
    scan("d1", [("libz", "1.0.0")], day=1)
    r = P("/deployments/d1/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "1.2.0"}]}, SCAN)
    st(r, 422, "validation_failed")
    r = P("/deployments/d1/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}]}, SCAN)
    st(r, 422, "validation_failed")
    st(scan_raw("d1", [("libz", "1.0.0"), ("libz", "1.1.0")], 2), 422, "validation_failed")
    st(scan_raw("d1", [("libz", "1.1.0")], 2), 409, "unknown_release")
    st(scan_raw("d1", [("libz", "1.0.0"), ("ghost", "1.0.0")], 2), 409, "unknown_release")
    eq(gdep("d1")["packages"], [{"package": "libz", "version": "1.0.0"}]); eq(gdep("d1")["last_scan_day"], 1)
    eq(summary()["day"], 1, "refusals must not raise day")


def scan_raw(dep, pkgs, day=0):
    return P(f"/deployments/{dep}/scans", {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]}, SCAN)


@check("scan.thirty_packages", "§2 up to 30 packages per deployment")
def _():
    setup()
    pk = [(f"pkg-{i:02d}", "1.0.0") for i in range(30)]
    for p, v in pk:
        rel(p, v)
    r = scan("d1", pk)
    eq(len(r.j["deployment"]["packages"]), 30)
    ok(r.dt < 1.0)


@check("scan.team_own_read", "§5 team reads its own deployments")
def _():
    setup()
    eq(gdep("d1", T1)["deployment_id"], "d1"); eq(gdep("d2", T1)["team_id"], "t1"); eq(gdep("d3", T2)["team_id"], "t2")


@check("change.basic", "§8 a change carries day and at least one of criticality/windows; new values on the record")
def _():
    setup()
    r = P("/deployments/d1/changes", {"day": 20, "criticality": 5, "windows": [1, 4]}, OPS); st(r, 200)
    eq(set(r.j), {"deployment"}); eq(set(r.j["deployment"]), DEP_KEYS)
    eq(r.j["deployment"]["criticality"], 5); eq(sorted(r.j["deployment"]["windows"]), [1, 4])
    r = P("/deployments/d1/changes", {"day": 21, "criticality": 2}, OPS); st(r, 200)
    eq(gdep("d1")["criticality"], 2); eq(sorted(gdep("d1")["windows"]), [1, 4], "windows kept")
    r = P("/deployments/d1/changes", {"day": 22, "windows": [6]}, OPS); st(r, 200)
    eq(gdep("d1")["criticality"], 2); eq(gdep("d1")["windows"], [6])
    eq(gdep("d1", T1)["criticality"], 2)
    eq(gdep("d2")["criticality"], 1)


@check("change.validation", "§8 a change needs at least one field; values as in §4")
def _():
    setup()
    for b in ({"day": 0}, {"day": 0, "criticality": 0}, {"day": 0, "criticality": 6}, {"day": 0, "criticality": "3"}, {"day": 0, "criticality": 3.5},
              {"day": 0, "windows": []}, {"day": 0, "windows": [1, 1]}, {"day": 0, "windows": [7]}, {"day": 0, "windows": [-1]},
              {"day": 0, "windows": "1"}, {"day": 0, "criticality": 2, "windows": [9]}, {"day": 0, "criticality": 2, "extra": 1},
              {"day": 0, "criticality": None}, {"day": 0, "windows": None}):
        st(P("/deployments/d1/changes", b, OPS), 422, "validation_failed", str(b))
    for b in ({"day": 0, "criticality": 1}, {"day": 0, "criticality": 5}, {"day": 0, "windows": [0, 1, 2, 3, 4, 5, 6]}, {"day": 0, "windows": [6]}):
        st(P("/deployments/d1/changes", b, OPS), 200, msg=str(b))


@check("change.fix_by_unchanged", "§8/§1.5 a change does not move the fix-by day of an open exposure")
def _():
    setup()
    rel("libz", "1.0.0"); adv("A1", "libz", [rng("1.0.0", "1.2.0")], 95, 1)
    scan("d1", [("libz", "1.0.0")], 4)
    before = allexp()[0]
    eq(before["fix_by"], 11)
    P("/deployments/d1/changes", {"day": 6, "criticality": 1, "windows": [2]}, OPS)
    after = allexp()[0]
    eq(after, before)
    eq(gdep("d1")["windows"], [2])


# ---------------------------------------------------------------- exposures
def vuln_world(sev=75, adv_day=0):
    setup()
    rel("libz", "1.0.0"); rel("libz", "1.1.0"); rel("libz", "1.2.0"); rel("libz", "1.10.0"); rel("libz", "1.9.0")
    adv("A1", "libz", [rng("1.0.0", "1.2.0")], sev, 120, day=adv_day)


@check("exp.open_via_scan", "§9 opens on the day rule 2 starts to hold, through a scan; shape and fix_by")
def _():
    vuln_world()
    scan("d1", [("libz", "1.0.0")], 4)
    r = exposures(); st(r, 200)
    eq(r.j, {"exposures": [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0",
                            "opened_day": 4, "fix_by": 34, "exploited": False, "overdue": False}], "has_more": False})


@check("exp.open_via_publication", "§9 opens ... through the advisory's publication")
def _():
    setup()
    rel("libz", "1.0.0"); scan("d1", [("libz", "1.0.0")], 2); scan("d3", [("libz", "1.0.0")], 3)
    eq(allexp(), [])
    adv("A1", "libz", [rng("1.0.0", "1.2.0")], 40, 1, day=6)
    ex = allexp()
    eq([(e["deployment_id"], e["opened_day"], e["fix_by"]) for e in ex], [("d1", 6, 96), ("d3", 6, 96)])


@check("exp.fix_by_table", "§9 fix_by = opened_day + 7 (sev>=90), +30 (70-89), +90 (40-69), +180 (<40)")
def _():
    setup()
    rel("libz", "1.0.0")
    table = [(100, 7), (95, 7), (90, 7), (89, 30), (75, 30), (70, 30), (69, 90), (50, 90), (40, 90), (39, 180), (1, 180), (0, 180)]
    for i, (sev, add) in enumerate(table):
        adv(f"S{i:02d}", "libz", [rng()], sev, 10, day=0)
    scan("d1", [("libz", "1.0.0")], 10)
    ex = {e["advisory_id"]: e for e in allexp()}
    for i, (sev, add) in enumerate(table):
        e = ex[f"S{i:02d}"]
        eq((e["opened_day"], e["fix_by"]), (10, 10 + add), f"sev {sev}")


@check("exp.closes_when_not_exposed", "§9 closes on the day rule 2 stops (fixed version, other version, package gone)")
def _():
    vuln_world()
    scan("d1", [("libz", "1.0.0")], 4); scan("d3", [("libz", "1.1.0")], 4)
    eq(len(allexp()), 2)
    scan("d1", [("libz", "1.2.0")], 5)
    eq([e["deployment_id"] for e in allexp()], ["d3"])
    scan("d3", [], 6)
    eq(allexp(), []); eq(summary()["open_exposures"], 0)
    scan("d3", [("libz", "1.1.0")], 7)
    scan("d3", [("libz", "1.10.0")], 8)     # 1.10.0 is newer than 1.2.0 (numeric compare)
    eq(allexp(), [])
    scan("d3", [("libz", "1.9.0")], 9)      # 1.9.0 is >= 1.2.0 numerically, so outside [1.0.0,1.2.0)
    eq(allexp(), [])


@check("exp.reopen_is_new", "§9 An exposure that closes and later holds again is a new exposure")
def _():
    vuln_world()
    scan("d1", [("libz", "1.0.0")], 4)
    e1 = allexp()[0]; eq((e1["opened_day"], e1["fix_by"]), (4, 34))
    scan("d1", [("libz", "1.2.0")], 5); eq(allexp(), [])
    scan("d1", [("libz", "1.1.0")], 9)
    e2 = allexp()[0]; eq((e2["opened_day"], e2["fix_by"], e2["version"]), (9, 39, "1.1.0"))


@check("exp.rescan_keeps_open", "§1.5/§9 a rescan that still holds keeps the same exposure (opened_day and fix_by unchanged)")
def _():
    vuln_world()
    scan("d1", [("libz", "1.0.0")], 4)
    scan("d1", [("libz", "1.0.0")], 20)
    e = allexp()[0]; eq((e["opened_day"], e["fix_by"]), (4, 34))
    scan("d1", [("libz", "1.0.0"), ("zz", "1.0.0")] if False else [("libz", "1.0.0")], 21)
    e = allexp()[0]; eq((e["opened_day"], e["fix_by"]), (4, 34))


@check("exp.rescan_other_vuln_version", "§9 version is the version the deployment runs; still exposed so same exposure", soft=True)
def _():
    vuln_world()
    scan("d1", [("libz", "1.0.0")], 4)
    scan("d1", [("libz", "1.1.0")], 8)
    e = allexp()[0]; eq((e["version"], e["opened_day"], e["fix_by"]), ("1.1.0", 4, 34))


@check("exp.ranges_semantics", "§3 inside a range when introduced null or v>=introduced and fixed null or v<fixed; any range counts")
def _():
    setup()
    for v in ("0.0.1", "0.9.9", "1.0.0", "1.4.9", "1.5.0", "1.9.0", "1.10.0", "2.0.0", "2.5.0", "3.0.0"):
        rel("rp", v)
    adv("AA", "rp", [rng("1.0.0", "1.5.0"), rng("2.0.0", None)], 50, 1)
    adv("AB", "rp", [rng(None, "1.0.0")], 50, 1)
    adv("AC", "rp", [rng("1.9.0", "1.10.0")], 50, 1)     # numeric ordering: 1.9.0 <= v < 1.10.0
    expect = {"0.0.1": {"AB"}, "0.9.9": {"AB"}, "1.0.0": {"AA"}, "1.4.9": {"AA"}, "1.5.0": set(), "1.9.0": {"AC"},
              "1.10.0": set(), "2.0.0": {"AA"}, "2.5.0": {"AA"}, "3.0.0": {"AA"}}
    for i, (v, want) in enumerate(expect.items()):
        scan("d1", [("rp", v)], 1 + i)
        got = {e["advisory_id"] for e in allexp()}
        eq(got, want, f"version {v}")


@check("exp.not_for_other_pkg", "§1.2 exposed exactly while it runs the advisory's package at a version inside a range")
def _():
    setup()
    rel("libz", "1.0.0"); rel("other", "1.0.0")
    adv("A1", "libz", [rng()], 50, 1)
    scan("d1", [("other", "1.0.0")], 1)
    eq(allexp(), [])
    rel("libz", "1.0.1", 2)       # a release alone changes nothing a deployment runs
    eq(allexp(), [])
    adv("A2", "nopkg", [rng()], 50, 1, day=2)     # package never released
    eq(allexp(), [])
    rel("nopkg", "1.0.0", 3)
    eq(allexp(), [])
    scan("d3", [("nopkg", "1.0.0")], 4)
    eq([(e["deployment_id"], e["advisory_id"], e["opened_day"]) for e in allexp()], [("d3", "A2", 4)])


@check("exp.exploited_flag", "§9 exploited is true once the advisory has an exploited_day; summary exploited_open")
def _():
    vuln_world()
    scan("d1", [("libz", "1.0.0")], 4)
    eq(allexp()[0]["exploited"], False); eq(summary()["exploited_open"], 0)
    P("/advisories/A1/exploited", {"day": 9}, FEED)
    e = allexp()[0]; eq(e["exploited"], True); eq(e["fix_by"], 34, "fix_by unaffected by exploit")
    eq(summary()["exploited_open"], 1)
    scan("d1", [("libz", "1.2.0")], 10)
    eq(summary()["exploited_open"], 0)


@check("exp.overdue_boundary", "§9 overdue is true when the highest accepted day is greater than fix_by")
def _():
    setup()
    rel("libz", "1.0.0"); adv("A1", "libz", [rng()], 90, 1)
    scan("d1", [("libz", "1.0.0")], 4)     # fix_by 11
    advance(11); eq(allexp()[0]["overdue"], False); eq(summary()["overdue"], 0)
    advance(12); e = allexp()[0]; eq(e["overdue"], True); eq(summary()["overdue"], 1)
    eq(e["fix_by"], 11)
    scan("d1", [], 13); eq(summary()["overdue"], 0)


@check("exp.order_pagination", "§9 open exposures in deployment_id order, then advisory_id; limit/after; has_more")
def _():
    extra = [{"deployment_id": n, "team_id": "t1", "criticality": 1, "windows": [0]} for n in ("d10", "d1a")]
    setup(extra_deps=extra)
    rel("libz", "1.0.0")
    ids = ["A2", "A10", "a1", "B", "A-1"]
    for i in ids:
        adv(i, "libz", [rng()], 10, 1)
    for d in ("d3", "d10", "d1", "d2", "d1a"):
        scan(d, [("libz", "1.0.0")], 1)
    want = [(d, a) for d in sorted(["d1", "d10", "d1a", "d2", "d3"]) for a in sorted(ids)]
    got = [(e["deployment_id"], e["advisory_id"]) for e in allexp()]
    eq(got, want)
    r = exposures(limit=1); eq((len(r.j["exposures"]), r.j["has_more"]), (1, True))
    walk, after = [], None
    while True:
        q = {"limit": 7}
        if after: q["after"] = after
        r = exposures(**q); st(r, 200)
        walk += [(e["deployment_id"], e["advisory_id"]) for e in r.j["exposures"]]
        if not r.j["has_more"]:
            break
        eq(len(r.j["exposures"]), 7)
        after = f'{walk[-1][0]}/{walk[-1][1]}'
    eq(walk, want, "paging walk")
    r = exposures(limit=len(want)); eq((len(r.j["exposures"]), r.j["has_more"]), (len(want), False), "exact fit")
    r = exposures(limit=len(want) - 1); eq((len(r.j["exposures"]), r.j["has_more"]), (len(want) - 1, True))
    r = exposures(after="d1/zzz"); eq(r.j["exposures"][0]["deployment_id"], "d10", "after a non-existent pair sorts by (dep, adv)")
    r = exposures(after="d1/A-1", limit=1); eq((r.j["exposures"][0]["deployment_id"], r.j["exposures"][0]["advisory_id"]), ("d1", "A10"))
    r = exposures(after="zz/zz"); eq(r.j, {"exposures": [], "has_more": False})
    r = exposures(deployment_id="d10", limit=2); eq([(e["deployment_id"], e["advisory_id"]) for e in r.j["exposures"]], [("d10", "A-1"), ("d10", "A10")])
    eq(r.j["has_more"], True)
    r = exposures(deployment_id="d10", after="d10/B"); eq([e["advisory_id"] for e in r.j["exposures"]], ["a1"])
    r = exposures(deployment_id="d2", limit=5); eq(len(r.j["exposures"]), 5); eq(r.j["has_more"], False)


@check("exp.default_limit_100", "§9 limit default 100, max 500")
def _():
    setup()
    rel("libz", "1.0.0")
    with cf.ThreadPoolExecutor(10) as ex:
        list(ex.map(lambda i: st(adv(f"B{i:03d}", "libz", [rng()], 10, 1), 201), range(520)))
    scan("d1", [("libz", "1.0.0")], 1)
    r = exposures(); eq((len(r.j["exposures"]), r.j["has_more"]), (100, True))
    r = exposures(limit=500); eq((len(r.j["exposures"]), r.j["has_more"]), (500, True))
    r = exposures(limit=500, after="d1/" + r.j["exposures"][-1]["advisory_id"]); eq((len(r.j["exposures"]), r.j["has_more"]), (20, False))
    eq(summary()["open_exposures"], 520)
    ok(max(x.dt for x in [exposures(limit=500), G("/summary")]) < 1.0)


@check("exp.param_errors", "§9 limit outside 1..500, after not two ids joined by '/' is 422; unknown deployment_id 404")
def _():
    setup()
    for q in ("limit=0", "limit=501", "limit=-1", "limit=abc", "limit=1.5", "limit=", "after=x", "after=a/b/c", "after=/", "after=a/", "after=/b",
              "after=a%20b/c", "after=" + "x" * 65 + "/a", "after=a/" + "x" * 65):
        r = G("/exposures?" + q); st(r, 422, "validation_failed", q)
    for q in ("limit=1", "limit=500", "limit=100", "after=d1/A1", "after=a.b:c_d-e/A-1"):
        st(G("/exposures?" + q), 200, msg=q)
    st(G("/exposures?deployment_id=nope"), 404, "not_found")
    st(G("/exposures?deployment_id=d3", T1), 404, "not_found")
    st(G("/exposures?deployment_id=d1", T2), 404, "not_found")
    st(G("/exposures?deployment_id=nope", T1), 404, "not_found")
    st(G("/exposures?deployment_id=d1", T1), 200)
    st(G("/exposures?deployment_id=d3", OPS), 200)
    st(G("/exposures?limit=0&deployment_id=nope"), 404, "not_found") if False else None


@check("exp.team_scoping", "§9 A team sees only its own deployments' exposures; ops sees all")
def _():
    vuln_world()
    for d in ("d1", "d2", "d3"):
        scan(d, [("libz", "1.0.0")], 1)
    eq([e["deployment_id"] for e in allexp(OPS)], ["d1", "d2", "d3"])
    eq([e["deployment_id"] for e in allexp(T1)], ["d1", "d2"])
    eq([e["deployment_id"] for e in allexp(T2)], ["d3"])
    r = exposures(T1, limit=1); eq((r.j["has_more"], len(r.j["exposures"])), (True, 1))
    r = exposures(T1, limit=2); eq((r.j["has_more"], len(r.j["exposures"])), (False, 2))
    r = exposures(T2, after="d1/A1"); eq([e["deployment_id"] for e in r.j["exposures"]], ["d3"])
    st(exposures(FEED), 403); st(exposures(None), 401)


@check("exp.empty", "§9 empty lists")
def _():
    setup()
    eq(exposures().j, {"exposures": [], "has_more": False})
    eq(exposures(T1).j, {"exposures": [], "has_more": False})


# ---------------------------------------------------------------- summary / weights
def weight(crit, sev, exploited, overdue):
    return crit * sev * (10 if exploited else 1) * (5 if overdue else 1)


@check("sum.empty", "§11 GET /summary on an empty fleet")
def _():
    setup()
    eq(summary(), {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
    st(G("/summary", T1), 403); st(G("/summary", None), 401)


@check("sum.formula", "§11 weight = criticality x severity x (10 if exploited_day<=d) x (5 if d>fix_by); risk sums open weights as of the highest day")
def _():
    setup()
    for p in ("libz", "net"):
        rel(p, "1.0.0")
    adv("H", "libz", [rng()], 95, 5)    # fix_by opened+7
    adv("M", "libz", [rng()], 50, 5)    # +90
    adv("L", "net", [rng()], 10, 5)     # +180
    scan("d1", [("libz", "1.0.0"), ("net", "1.0.0")], 1)   # crit 3: H(95) M(50) L(10)
    scan("d2", [("libz", "1.0.0")], 1)                       # crit 1
    scan("d3", [("net", "1.0.0")], 1)                        # crit 5
    exp_risk = 3 * (95 + 50 + 10) + 1 * (95 + 50) + 5 * 10
    s = summary(); eq(s, {"day": 1, "open_exposures": 6, "overdue": 0, "exploited_open": 0, "risk": exp_risk})
    P("/advisories/M/exploited", {"day": 2}, FEED)
    exp_risk += 3 * 50 * 9 + 1 * 50 * 9
    s = summary(); eq(s, {"day": 2, "open_exposures": 6, "overdue": 0, "exploited_open": 2, "risk": exp_risk})
    advance(9)       # H fix_by = 8: overdue (day 9 > 8), x5 on H for d1,d2
    exp_risk += 3 * 95 * 4 + 1 * 95 * 4
    s = summary(); eq(s, {"day": 9, "open_exposures": 6, "overdue": 2, "exploited_open": 2, "risk": exp_risk})
    advance(8) if False else None
    P("/deployments/d1/changes", {"day": 10, "criticality": 1}, OPS)   # d1: 3 -> 1
    exp_risk -= (3 - 1) * (95 * 5 + 50 * 10 + 10)
    s = summary(); eq(s, {"day": 10, "open_exposures": 6, "overdue": 2, "exploited_open": 2, "risk": exp_risk})
    eq([e["overdue"] for e in allexp() if e["advisory_id"] == "H"], [True, True])
    scan("d1", [("libz", "1.0.0")], 10)    # d1 drops L
    exp_risk -= 1 * 10
    eq(summary()["risk"], exp_risk)
    # day 8 would not be overdue yet: H fix_by is day 8; at day 8 itself not overdue (checked in exp.overdue_boundary)


@check("sum.day_equals_highest", "§11 summary day is the highest accepted day")
def _():
    setup()
    eq(summary()["day"], 0)
    advance(5); eq(summary()["day"], 5)
    P("/releases", {"package": "tick", "version": "9.9.9", "day": 3}, FEED)
    eq(summary()["day"], 5)


# ---------------------------------------------------------------- plans
def plan_resp_ok(r, day, slots):
    st(r, 201)
    eq(set(r.j), {"plan"}); p = r.j["plan"]
    eq((p["day"], p["slots"]), (day, slots)); ok(isinstance(p["upgrades"], list))
    for u in p["upgrades"]:
        eq(set(u), {"deployment_id", "package", "version"})
    return p


@check("plan.shape_and_bounds", "§10 slots is an integer 0..1000; 201 {plan}; one plan per day 409 already_planned")
def _():
    setup()
    plan_resp_ok(P("/plans", {"day": 1, "slots": 0}, OPS), 1, 0)
    eq(P("/plans", {"day": 2, "slots": 0}, OPS).j["plan"]["upgrades"], [])
    plan_resp_ok(P("/plans", {"day": 3, "slots": 1000}, OPS), 3, 1000)
    for s in (-1, 1001, 5.5, "5", None, True, [], 10**9):
        st(P("/plans", {"day": 4, "slots": s}, OPS), 422, "validation_failed", str(s))
    st(P("/plans", {"day": 4}, OPS), 422); st(P("/plans", {"slots": 1}, OPS), 422)
    st(P("/plans", {"day": 3, "slots": 1}, OPS), 409, "already_planned")
    st(P("/plans", {"day": 3, "slots": 1000}, OPS), 409, "already_planned")
    plan_resp_ok(P("/plans", {"day": 4, "slots": 1}, OPS), 4, 1)


def upgrades_world():
    """d1(crit3,win 0/3) runs libz 1.0.0; advisory A1 [1.0.0,1.2.0); libz 1.1.0, 1.2.0, 1.3.0 released."""
    setup()
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        rel("libz", v)
    adv("A1", "libz", [rng("1.0.0", "1.2.0")], 80, 100)


@check("plan.basic_upgrade", "§10/§1.3 a plan upgrades a deployment in its window to a released newer version that closes the exposure")
def _():
    upgrades_world()
    scan("d1", [("libz", "1.0.0")], 1)
    p = plan_resp_ok(P("/plans", {"day": 3, "slots": 5}, OPS), 3, 5)    # 3 mod 7 = 3, in d1's windows
    eq(len(p["upgrades"]), 1)
    u = p["upgrades"][0]
    eq((u["deployment_id"], u["package"]), ("d1", "libz"))
    ok(vkey(u["version"]) >= vkey("1.2.0") and u["version"] in ("1.2.0", "1.3.0"), f"upgrade must close A1: {u}")
    eq(len(allexp()), 1, "plan changes nothing a deployment runs")
    eq(gdep("d1")["packages"], [{"package": "libz", "version": "1.0.0"}])
    scan("d1", [("libz", u["version"])], 3)       # the team carries it out, the scanner reports
    eq(allexp(), [])


@check("plan.windows", "§1.3 only deployments whose windows include the plan's day (day mod 7)")
def _():
    upgrades_world()
    scan("d1", [("libz", "1.0.0")], 1)      # windows [0,3]
    p1 = plan_resp_ok(P("/plans", {"day": 2, "slots": 5}, OPS), 2, 5); eq(p1["upgrades"], [])
    p2 = plan_resp_ok(P("/plans", {"day": 4, "slots": 5}, OPS), 4, 5); eq(p2["upgrades"], [])
    p3 = plan_resp_ok(P("/plans", {"day": 7, "slots": 5}, OPS), 7, 5); eq(len(p3["upgrades"]), 1, "day 7 mod 7 = 0")


@check("plan.windows_mod", "§3 A day d is in a deployment's windows when d mod 7 is one of its windows")
def _():
    upgrades_world()
    scan("d1", [("libz", "1.0.0")], 1)
    p = plan_resp_ok(P("/plans", {"day": 17, "slots": 1}, OPS), 17, 1)      # 17 mod 7 = 3
    eq(len(p["upgrades"]), 1)
    p = plan_resp_ok(P("/plans", {"day": 21, "slots": 1}, OPS), 21, 1)      # 0; d1 still runs 1.0.0 (plan changes nothing)
    eq(len(p["upgrades"]), 1)
    p = plan_resp_ok(P("/plans", {"day": 22, "slots": 1}, OPS), 22, 1)      # 1: no
    eq(p["upgrades"], [])
    p = plan_resp_ok(P("/plans", {"day": 700, "slots": 1}, OPS), 700, 1)    # 700 mod 7 = 0
    eq(len(p["upgrades"]), 1)
    p = plan_resp_ok(P("/plans", {"day": 701, "slots": 1}, OPS), 701, 1)    # 1: no
    eq(p["upgrades"], [])


@check("plan.change_windows_used", "§8 plans asked for after a change use the new windows")
def _():
    upgrades_world()
    scan("d1", [("libz", "1.0.0")], 1)
    P("/deployments/d1/changes", {"day": 5, "windows": [5]}, OPS)
    eq(plan_resp_ok(P("/plans", {"day": 7, "slots": 3}, OPS), 7, 3)["upgrades"], [])     # 0 no longer
    eq(len(plan_resp_ok(P("/plans", {"day": 12, "slots": 3}, OPS), 12, 3)["upgrades"]), 1)   # 12 mod 7 = 5


@check("plan.slots_cap_and_fill", "§1.3/§1.4 at most slots upgrades; fewer than slots only when no further upgrade would close an exposure")
def _():
    deps = [{"deployment_id": f"e{i:02d}", "team_id": "t1", "criticality": 1 + i % 5, "windows": [0]} for i in range(10)]
    setup(extra_deps=deps)
    for v in ("1.0.0", "1.2.0"):
        rel("libz", v)
    adv("A1", "libz", [rng("1.0.0", "1.2.0")], 50, 1)
    for d in deps:
        scan(d["deployment_id"], [("libz", "1.0.0")], 1)
    p = plan_resp_ok(P("/plans", {"day": 7, "slots": 4}, OPS), 7, 4)
    eq(len(p["upgrades"]), 4, "exactly slots when more closable than slots")
    eq(len({u["deployment_id"] for u in p["upgrades"]}), 4)
    p = plan_resp_ok(P("/plans", {"day": 14, "slots": 7}, OPS), 14, 7)
    eq(len(p["upgrades"]), 7)
    p = plan_resp_ok(P("/plans", {"day": 21, "slots": 1000}, OPS), 21, 1000)
    eq(len(p["upgrades"]), 10, "no more than closable pairs")
    p = plan_resp_ok(P("/plans", {"day": 28, "slots": 0}, OPS), 28, 0)
    eq(p["upgrades"], [])


@check("plan.one_per_pair", "§1.3 at most one upgrade per deployment and package")
def _():
    setup()
    for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0", "3.0.0"):
        rel("libz", v)
    adv("A1", "libz", [rng("1.0.0", "1.2.0")], 80, 1)
    adv("A2", "libz", [rng("1.2.0", "2.0.0")], 90, 1)
    adv("A3", "libz", [rng("1.0.0", "3.0.0")], 20, 1)
    scan("d3", [("libz", "1.0.0")], 1)
    p = plan_resp_ok(P("/plans", {"day": 3, "slots": 50}, OPS), 3, 50)
    eq(len(p["upgrades"]), 1, "three advisories on one deployment+package: one upgrade")
    u = p["upgrades"][0]
    ok(u["deployment_id"] == "d3" and u["package"] == "libz" and vkey(u["version"]) > vkey("1.0.0") and u["version"] in ("1.1.0", "1.2.0", "2.0.0", "3.0.0"), str(u))


@check("plan.only_running_packages_newer_released", "§1.3 only packages the deployment runs, only to a released newer version")
def _():
    setup()
    for p_, v in (("libz", "1.0.0"), ("libz", "1.1.0"), ("libz", "0.5.0"), ("net", "1.0.0"), ("net", "2.0.0")):
        rel(p_, v)
    adv("A1", "libz", [rng("1.0.0", "1.1.0")], 80, 1)
    adv("A2", "net", [rng()], 80, 1)           # net: every version affected; nothing closes
    adv("A3", "ghost", [rng()], 80, 1)         # unreleased package, nobody runs it
    scan("d3", [("libz", "1.0.0"), ("net", "1.0.0")], 1)
    p = plan_resp_ok(P("/plans", {"day": 3, "slots": 10}, OPS), 3, 10)
    for u in p["upgrades"]:
        ok(u["package"] in ("libz", "net"), str(u))
        ok(vkey(u["version"]) > vkey({"libz": "1.0.0", "net": "1.0.0"}[u["package"]]), str(u))
        ok(u["version"] in ({"libz": ("1.1.0",), "net": ("2.0.0",)}[u["package"]]), f"unreleased/non-newer: {u}")
    ok(any(u["package"] == "libz" and u["version"] == "1.1.0" for u in p["upgrades"]), "libz upgrade that closes A1 expected")
    ok(not any(u["package"] == "ghost" for u in p["upgrades"]))
    # never downgrade: libz 0.5.0 exists but is older
    scan("d3", [("libz", "1.1.0")], 3)
    p = plan_resp_ok(P("/plans", {"day": 4, "slots": 10}, OPS), 4, 10)
    ok(all(not (u["package"] == "libz") for u in p["upgrades"]), f"nothing newer than 1.1.0 for libz: {p}")


@check("plan.version_numeric_compare", "§3 1.10.0 is newer than 1.9.0 (numeric component compare)")
def _():
    setup()
    for v in ("1.9.0", "1.10.0"):
        rel("libz", v)
    adv("A1", "libz", [rng(None, "1.10.0")], 80, 1)
    scan("d3", [("libz", "1.9.0")], 1)
    p = plan_resp_ok(P("/plans", {"day": 1, "slots": 3}, OPS), 1, 3)
    eq(p["upgrades"], [{"deployment_id": "d3", "package": "libz", "version": "1.10.0"}])


@check("plan.no_closing_version_available", "§1.4 no upgrade closes an exposure -> plan may be short")
def _():
    setup()
    rel("libz", "1.0.0"); rel("libz", "1.1.0")
    adv("A1", "libz", [rng()], 80, 1)
    scan("d3", [("libz", "1.0.0")], 1)
    p = plan_resp_ok(P("/plans", {"day": 1, "slots": 3}, OPS), 1, 3)
    ok(len(p["upgrades"]) <= 1, str(p))


@check("plan.nothing_to_do", "§1.4 no open exposures -> no upgrades required; nothing exposed is not upgraded needlessly", soft=True)
def _():
    setup()
    rel("libz", "1.0.0"); rel("libz", "1.1.0")
    scan("d3", [("libz", "1.0.0")], 1)
    p = plan_resp_ok(P("/plans", {"day": 1, "slots": 3}, OPS), 1, 3)
    ok(p["upgrades"] == [], f"upgrades with no exposure (allowed by rule 3 but wasteful): {p}")


@check("plan.exploited_ranked_first", "§14 baseline policy: weight order; exploited exposure first when slots are scarce", soft=True)
def _():
    setup()
    for v in ("1.0.0", "1.2.0"):
        rel("libz", v); rel("net", v)
    adv("A1", "libz", [rng(None, "1.2.0")], 50, 1)
    adv("A2", "net", [rng(None, "1.2.0")], 50, 1)
    scan("d3", [("libz", "1.0.0")], 1); scan("d1", [("net", "1.0.0")], 1)     # d3 crit 5, d1 crit 3
    P("/advisories/A2/exploited", {"day": 2}, FEED)                            # d1/A2 weight 3*50*10 > d3/A1 5*50
    p = plan_resp_ok(P("/plans", {"day": 7, "slots": 1}, OPS), 7, 1)
    eq(p["upgrades"], [{"deployment_id": "d1", "package": "net", "version": "1.2.0"}])


@check("plan.ranking_tiebreak", "§14 baseline: weight, then lower deployment_id, then lower advisory_id", soft=True)
def _():
    deps = [{"deployment_id": n, "team_id": "t1", "criticality": 2, "windows": [0]} for n in ("b", "a")]
    setup(extra_deps=deps)
    rel("libz", "1.0.0"); rel("libz", "1.2.0")
    adv("A1", "libz", [rng(None, "1.2.0")], 50, 1)
    for d in ("a", "b", "d1"):
        scan(d, [("libz", "1.0.0")], 1)
    p = plan_resp_ok(P("/plans", {"day": 7, "slots": 2}, OPS), 7, 2)
    eq(sorted(u["deployment_id"] for u in p["upgrades"]), ["a", "d1"])   # d1 crit 3 first, then tie a<b


# ---------------------------------------------------------------- oracle-driven random world
class Oracle:
    def __init__(s, cfgd):
        s.deps = {d["deployment_id"]: dict(d, pk={}) for d in cfgd["deployments"]}
        s.rels = {}           # pkg -> set(version)
        s.advs = {}           # id -> dict
        s.open = {}           # (dep, adv) -> opened_day
        s.cur = 0
        s.plans = {}

    def holds(s, dep, a):
        v = s.deps[dep]["pk"].get(a["package"])
        if v is None:
            return False
        return any((r["introduced"] is None or vkey(v) >= vkey(r["introduced"])) and (r["fixed"] is None or vkey(v) < vkey(r["fixed"])) for r in a["ranges"])

    def sync(s, day):
        s.cur = day
        for dep in s.deps:
            for aid, a in s.advs.items():
                h, o = s.holds(dep, a), (dep, aid) in s.open
                if h and not o:
                    s.open[(dep, aid)] = day
                elif o and not h:
                    del s.open[(dep, aid)]

    @staticmethod
    def fixby(sev, opened):
        return opened + (7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180)

    def expo(s):
        out = []
        for (dep, aid), od in sorted(s.open.items()):
            a = s.advs[aid]
            fb = s.fixby(a["severity"], od)
            out.append({"deployment_id": dep, "advisory_id": aid, "package": a["package"], "version": s.deps[dep]["pk"][a["package"]],
                        "opened_day": od, "fix_by": fb, "exploited": a["exploited_day"] is not None, "overdue": s.cur > fb})
        return out

    def summary(s):
        e = s.expo(); risk = 0
        for x in e:
            a = s.advs[x["advisory_id"]]
            risk += s.deps[x["deployment_id"]]["criticality"] * a["severity"] * (10 if a["exploited_day"] is not None and a["exploited_day"] <= s.cur else 1) * (5 if s.cur > x["fix_by"] else 1)
        return {"day": s.cur, "open_exposures": len(e), "overdue": sum(x["overdue"] for x in e),
                "exploited_open": sum(x["exploited"] for x in e), "risk": risk}

    def closes(s, dep, pkg, v):
        return any(a["package"] == pkg and (dep, aid) in s.open and not any(
            (r["introduced"] is None or vkey(v) >= vkey(r["introduced"])) and (r["fixed"] is None or vkey(v) < vkey(r["fixed"])) for r in a["ranges"])
            for aid, a in s.advs.items())

    def validate_plan(s, day, slots, ups):
        ok(len(ups) <= slots, f"{len(ups)} upgrades > slots {slots}")
        seen = set()
        for u in ups:
            dep, pkg, v = u["deployment_id"], u["package"], u["version"]
            ok(dep in s.deps, f"unknown deployment {u}")
            ok(day % 7 in s.deps[dep]["windows"], f"{u} outside windows on day {day}")
            ok(pkg in s.deps[dep]["pk"], f"{u} package not run")
            ok(v in s.rels.get(pkg, ()), f"{u} not released")
            ok(vkey(v) > vkey(s.deps[dep]["pk"][pkg]), f"{u} not newer")
            ok((dep, pkg) not in seen, f"two upgrades for {dep}/{pkg}")
            seen.add((dep, pkg))
        if len(ups) < slots:
            for dep, d in s.deps.items():
                if day % 7 not in d["windows"]:
                    continue
                for pkg, cur in d["pk"].items():
                    if (dep, pkg) in seen:
                        continue
                    for v in s.rels.get(pkg, ()):
                        if vkey(v) > vkey(cur) and s.closes(dep, pkg, v):
                            raise CheckFail(f"plan short ({len(ups)}<{slots}) but {dep}/{pkg}->{v} would close an open exposure (day {day})")


def run_random_world(seed, days=14):
    rnd = random.Random(seed)
    deps = [{"deployment_id": f"dep{i:02d}", "team_id": "t1" if i % 2 else "t2", "criticality": rnd.randint(1, 5),
             "windows": sorted(rnd.sample(range(7), rnd.randint(1, 4)))} for i in range(14)]
    c = cfg(deps=deps); st(call("POST", "/_test/reset", body=c), 204)
    o = Oracle(c)
    pkgs = [f"pk{i}" for i in range(6)]
    for p in pkgs:
        o.rels[p] = set()
    def release(p, v, d):
        rel(p, v, d); o.rels[p].add(v)
    def pushscan(dep, d):
        scan(dep, sorted(o.deps[dep]["pk"].items()), d); o.sync(d)
    for p in pkgs:
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            release(p, v, 0)
    o.sync(0)
    for dep in o.deps:
        o.deps[dep]["pk"] = {p: rnd.choice(["1.0.0", "1.1.0", "1.2.0"]) for p in rnd.sample(pkgs, rnd.randint(0, 5))}
        pushscan(dep, 0)
    nadv = 0
    for day in range(1, days + 1):
        for _ in range(rnd.randint(0, 2)):
            p = rnd.choice(pkgs); nadv += 1; aid = f"ADV{nadv:03d}"
            vs = sorted(o.rels[p], key=vkey)
            a, b = sorted(rnd.sample(vs, 2), key=vkey) if len(vs) > 1 else (vs[0], None)
            rs = rng(rnd.choice([a, None]), b) if rnd.random() < 0.8 else rng(a, None)
            a_ = {"advisory_id": aid, "package": p, "ranges": [rs] + ([rng(vs[0], vs[0] if False else None)] if False else []),
                  "severity": rnd.choice([0, 20, 40, 69, 70, 89, 90, 100, rnd.randint(0, 100)]), "likelihood": rnd.randint(0, 1000)}
            adv(aid, p, a_["ranges"], a_["severity"], a_["likelihood"], day)
            o.advs[aid] = dict(a_, exploited_day=None); o.sync(day)
        if o.advs and rnd.random() < 0.4:
            aid = rnd.choice([k for k, a in o.advs.items() if a["exploited_day"] is None] or [None])
            if aid:
                st(P(f"/advisories/{aid}/exploited", {"day": day}, FEED), 200); o.advs[aid]["exploited_day"] = day; o.sync(day)
        if rnd.random() < 0.7:
            p = rnd.choice(pkgs); v = f"1.{3 + day}.0"
            release(p, v, day); o.sync(day)
        if rnd.random() < 0.5:   # team deploys on its own
            dep = rnd.choice(list(o.deps)); pk = o.deps[dep]["pk"]
            p = rnd.choice(pkgs); pk[p] = rnd.choice(sorted(o.rels[p], key=vkey)); pushscan(dep, day)
        if rnd.random() < 0.4:
            dep = rnd.choice(list(o.deps)); body = {"day": day}
            if rnd.random() < 0.6: body["criticality"] = rnd.randint(1, 5)
            if rnd.random() < 0.6 or len(body) == 1: body["windows"] = sorted(rnd.sample(range(7), rnd.randint(1, 5)))
            st(P(f"/deployments/{dep}/changes", body, OPS), 200)
            o.deps[dep].update({k: v for k, v in body.items() if k != "day"}); o.sync(day)
        eq(allexp(), o.expo(), f"seed {seed} day {day} exposures before plan")
        eq(summary(), o.summary(), f"seed {seed} day {day} summary before plan")
        slots = rnd.choice([0, 1, 2, 3, 5, 8, 1000])
        r = P("/plans", {"day": day, "slots": slots}, OPS); p = plan_resp_ok(r, day, slots)
        o.validate_plan(day, slots, p["upgrades"])
        eq(allexp(), o.expo(), f"seed {seed} day {day} plan changed exposures")
        for u in p["upgrades"]:
            o.deps[u["deployment_id"]]["pk"][u["package"]] = u["version"]
        for dep in {u["deployment_id"] for u in p["upgrades"]}:
            pushscan(dep, day)
        eq(allexp(), o.expo(), f"seed {seed} day {day} exposures after carrying out")
        eq(summary(), o.summary(), f"seed {seed} day {day} summary after")
    return o


for _seed in (1, 2, 3, 4):
    check(f"plan.random_world_{_seed}", "§1, §3, §9, §10, §11 oracle replay: exposures, summary, plan rules every day")(
        (lambda sd: (lambda: run_random_world(sd)))(_seed))


# ---------------------------------------------------------------- export / import
def snapshot():
    out = {"summary": summary(), "exposures": allexp(), "deps": {d: gdep(d) for d in ("d1", "d2", "d3")}}
    for a in ("A1", "A2"):
        r = G(f"/advisories/{a}"); out["adv" + a] = (r.s, r.j)
    return out


def rich_world():
    setup()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        rel("libz", v, 1)
    adv("A1", "libz", [rng("1.0.0", "1.2.0")], 80, 100, day=2)
    adv("A2", "libz", [rng("1.1.0", None)], 30, 100, day=2)
    scan("d1", [("libz", "1.0.0")], 3); scan("d3", [("libz", "1.1.0")], 3)
    P("/advisories/A1/exploited", {"day": 4}, FEED)
    P("/deployments/d2/changes", {"day": 5, "criticality": 4, "windows": [2, 5]}, OPS, key="ch-1")
    r = P("/plans", {"day": 7, "slots": 2}, OPS, key="plan-7"); st(r, 201)
    P("/tokens", {"team_id": "t2", "token": "t2-moved", "day": 8}, OPS, key="tok-8")
    P("/releases", {"package": "libz", "version": "1.2.0", "day": 8}, FEED, key="dupe-rel")
    P("/tokens", {"role": "scanner", "token": "scan-moved", "day": 9}, OPS, key="tok-9")
    return r


@check("xfer.roundtrip", "§13 export then import restores the service: all state, tokens, day, completed responses")
def _():
    plan_r = rich_world()
    before = snapshot()
    ex = call("GET", "/_test/export"); st(ex, 200)
    ok(isinstance(ex.j, (dict, list)), "export must be a JSON document")
    # mutate everything, then import
    setup(deps=[{"deployment_id": "zzz", "team_id": "t1", "criticality": 1, "windows": [1]}])
    rel("other", "5.0.0", 50)
    r = call("POST", "/_test/import", raw=ex.t); st(r, 204)
    eq(snapshot(), before, "state after import")
    # highest day (9) restored
    eq(summary()["day"], 9)
    st(P("/releases", {"package": "late", "version": "1.0.0", "day": 8}, FEED), 409, "stale_time")
    # tokens
    st(G("/deployments/d3", "t2-moved"), 200); st(G("/deployments/d3", T2), 401)
    st(P("/deployments/d1/scans", {"day": 9, "packages": []}, "scan-moved"), 200)
    st(P("/deployments/d1/scans", {"day": 9, "packages": []}, SCAN), 401)
    st(P("/tokens", {"team_id": "t1", "token": T2, "day": 9}, OPS), 409, "token_taken")
    # plans
    st(P("/plans", {"day": 7, "slots": 2}, OPS), 409, "stale_time")
    # idempotent responses survive
    r = P("/plans", {"day": 7, "slots": 2}, OPS, key="plan-7"); eq((r.s, r.j), (plan_r.s, plan_r.j))
    r = P("/releases", {"package": "libz", "version": "1.2.0", "day": 8}, FEED, key="dupe-rel"); st(r, 409, "already_released")
    r = P("/tokens", {"team_id": "t2", "token": "t2-moved", "day": 8}, OPS, key="tok-8"); st(r, 200)
    r = P("/releases", {"package": "libz", "version": "9.9.9", "day": 8}, FEED, key="dupe-rel"); st(r, 409, "idempotency_key_reuse")
    # behaves as the exporter would: further work proceeds normally
    st(P("/plans", {"day": 9, "slots": 1}, OPS), 201)
    st(P("/plans", {"day": 9, "slots": 1}, OPS), 409, "already_planned")
    eq(P("/deployments/d2/changes", {"day": 10, "criticality": 4}, OPS).s, 200)


@check("xfer.export_idempotent", "§13 export is stable and a second import of the same doc is fine")
def _():
    rich_world()
    e1 = call("GET", "/_test/export"); e2 = call("GET", "/_test/export"); st(e1, 200)
    eq(e1.j, e2.j, "export changed with no writes")
    st(call("POST", "/_test/import", raw=e1.t), 204); st(call("POST", "/_test/import", raw=e1.t), 204)
    eq(call("GET", "/_test/export").j, e1.j, "export after import differs")


@check("xfer.foreign_422", "§13 an import of a document the service did not produce is 422 validation_failed and changes nothing")
def _():
    rich_world()
    before = snapshot()
    ex = call("GET", "/_test/export").j
    docs = [b"", b"{", b"[]", b"null", b"12", b'"x"', b"{}", json.dumps(cfg()).encode(), json.dumps({"hello": "world"}).encode(),
            json.dumps({"teams": [], "deployments": []}).encode(), json.dumps([ex]).encode()]
    if isinstance(ex, dict):
        docs.append(json.dumps({**ex, "unexpected_field_zz": 1}).encode())
        for k in list(ex)[:12]:
            d = dict(ex); d[k] = {"bad": [1, 2, {"x": None}]} if not isinstance(ex[k], str) else 12345
            docs.append(json.dumps(d).encode())
    bad = []
    for d in docs:
        r = call("POST", "/_test/import", raw=d)
        if r.s != 422 or r.code != "validation_failed":
            bad.append((d[:60], r.s, r.t[:80]))
            call("POST", "/_test/import", raw=json.dumps(ex).encode())   # restore if it was accepted
    ok(not bad, f"foreign docs accepted: {bad}")
    eq(snapshot(), before, "failed import changed state")


@check("xfer.missing_keys_422", "§13 a doc missing parts the service produces is not one it produced", soft=True)
def _():
    rich_world()
    before = snapshot()
    ex = call("GET", "/_test/export").j
    ok(isinstance(ex, dict), "export is an object")
    bad = []
    for k in ex:
        d = {kk: vv for kk, vv in ex.items() if kk != k}
        r = call("POST", "/_test/import", raw=json.dumps(d).encode())
        if r.s != 422:
            bad.append((k, r.s))
            call("POST", "/_test/import", raw=json.dumps(ex).encode())
    ok(not bad, f"accepted with a missing top-level key: {bad}")
    eq(snapshot(), before)


@check("xfer.no_auth_and_timing", "§2/§13 /_test endpoints need no token; import/export answer within 10 s", soft=False)
def _():
    rich_world()
    r = call("GET", "/_test/export", tok=None); st(r, 200)
    ok(r.dt < 10)
    r2 = call("POST", "/_test/import", raw=r.t); st(r2, 204); ok(r2.dt < 10)
