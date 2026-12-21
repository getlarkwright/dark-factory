"""Stage 1 checks: runtime contract, auth, validation, days, tokens, idempotency, reset. From the text only."""
import copy, json, threading, concurrent.futures as cf
from s1lib import *

REG = []


def check(name, req, soft=False):
    def d(fn):
        REG.append((name, req, soft, fn))
        return fn
    return d


A1 = {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
      "severity": 75, "likelihood": 120, "day": 0}
VALID = {  # path, token, body, [mutable int fields], [string fields]
    "release": ("/releases", FEED, {"package": "libz", "version": "1.2.0", "day": 0}),
    "advisory": ("/advisories", FEED, dict(A1, advisory_id="A9")),
    "exploited": ("/advisories/A1/exploited", FEED, {"day": 0}),
    "scan": ("/deployments/d1/scans", SCAN, {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}),
    "change": ("/deployments/d1/changes", OPS, {"day": 0, "criticality": 2, "windows": [1]}),
    "token": ("/tokens", OPS, {"team_id": "t1", "token": "newtok", "day": 0}),
    "token_role": ("/tokens", OPS, {"role": "feed", "token": "newtok", "day": 0}),
    "plan": ("/plans", OPS, {"day": 0, "slots": 1}),
}


def base_world():
    setup()
    rel("libz", "1.0.0")
    rel("libz", "1.2.0")
    adv("A1", "libz", [rng("1.0.0", "1.2.0")], 75, 120)


# ---------------------------------------------------------------- health / auth
@check("health.ok", "§4 GET /health returns 200 once the service is ready")
def _():
    st(call("GET", "/health"), 200)


@check("auth.401", "§5 A missing or unknown token is 401 unauthenticated")
def _():
    base_world()
    for tok in (None, "nope", OPS + "x", ""):
        st(G("/summary", tok), 401, "unauthenticated")
    st(call("GET", "/summary", headers={"Authorization": "Basic " + OPS}), 401, "unauthenticated")
    st(call("GET", "/summary", headers={"Authorization": OPS}), 401, "unauthenticated")
    st(P("/releases", {"package": "x", "version": "1.0.0", "day": 0}, "bad"), 401, "unauthenticated")
    st(call("GET", "/deployments/d1", tok="zzz"), 401, "unauthenticated")


@check("auth.health_open", "§5 Every endpoint except /health and /_test/ requires a bearer token")
def _():
    st(call("GET", "/health", tok="garbage"), 200)
    st(call("GET", "/_test/export"), 200)


FORBID = [  # (method, path, body, token) -> must be 403
    ("POST", "/releases", {"package": "x", "version": "1.0.0", "day": 0}, [SCAN, OPS, T1]),
    ("POST", "/advisories", dict(A1, advisory_id="Z"), [SCAN, OPS, T1]),
    ("POST", "/advisories/A1/exploited", {"day": 0}, [SCAN, OPS, T1]),
    ("POST", "/deployments/d1/scans", {"day": 0, "packages": []}, [FEED, OPS, T1]),
    ("POST", "/deployments/d1/changes", {"day": 0, "criticality": 2}, [FEED, SCAN, T1]),
    ("POST", "/tokens", {"team_id": "t1", "token": "q", "day": 0}, [FEED, SCAN, T1]),
    ("POST", "/plans", {"day": 0, "slots": 1}, [FEED, SCAN, T1]),
    ("GET", "/summary", None, [FEED, SCAN, T1]),
    ("GET", "/advisories/A1", None, [FEED, SCAN, T1]),
    ("GET", "/deployments/d1", None, [FEED, SCAN]),
    ("GET", "/exposures", None, [FEED, SCAN]),
]


@check("auth.403_matrix", "§5 A token that is known but not allowed to make the call is 403 forbidden")
def _():
    base_world()
    bad = []
    for m, p, b, toks in FORBID:
        for t in toks:
            r = call(m, p, body=b, tok=t)
            if r.s != 403 or r.code != "forbidden":
                bad.append((m, p, t, r.s, r.t[:80]))
    ok(not bad, f"403 matrix failures: {bad}")


@check("auth.403_no_effect", "§5 forbidden call changes nothing")
def _():
    base_world()
    for t in (SCAN, OPS, T1):
        P("/releases", {"package": "evil", "version": "1.0.0", "day": 50}, t)
    eq(summary()["day"], 0, "day after forbidden calls")
    st(scan_raw("d1", [("evil", "1.0.0")]), 409, "unknown_release")


def scan_raw(dep, pkgs, day=0):
    return P(f"/deployments/{dep}/scans", {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]}, SCAN)


@check("auth.team_other_dep_404", "§5 Another team's deployment is 404 not_found to a team, not 403")
def _():
    base_world()
    st(G("/deployments/d3", T1), 404, "not_found")
    st(G("/deployments/d1", T2), 404, "not_found")
    st(G("/deployments/d1", T1), 200)
    st(G("/deployments/d1", OPS), 200)
    st(G("/deployments/nope", T1), 404, "not_found")
    st(G("/deployments/nope", OPS), 404, "not_found")


@check("order.token_perm_path_body", "§4 checked in order: token, what the caller may do, ids in the path, the body")
def _():
    base_world()
    st(P("/deployments/nope/scans", {"junk": 1}, "bad"), 401)
    st(P("/deployments/nope/scans", {"junk": 1}, FEED), 403)          # permission before path id
    st(P("/deployments/nope/scans", {"day": 0, "packages": []}, FEED), 403)
    st(P("/deployments/nope/scans", {"junk": 1}, SCAN), 404, "not_found")  # path id before body
    st(P("/advisories/nope/exploited", {"junk": 1}, FEED), 404, "not_found")
    st(P("/deployments/nope/changes", {"junk": 1}, OPS), 404, "not_found")
    st(P("/deployments/d1/scans", {"junk": 1}, SCAN), 422, "validation_failed")
    st(P("/deployments/nope/changes", {"day": 0}, OPS), 404, "not_found")


@check("order.body_before_repeated_key", "§4 ... the body, a repeated key (§12), stale_time, then the state")
def _():
    base_world()
    k = "key-order-1"
    st(P("/releases", {"package": "p", "version": "1.0.0", "day": 0}, FEED, key=k), 201)
    st(P("/releases", {"package": "p", "version": "BAD", "day": 0}, FEED, key=k), 422, "validation_failed")
    st(P("/releases", {"package": "p", "version": "1.0.1", "day": 0}, FEED, key=k), 409, "idempotency_key_reuse")


@check("order.stale_before_state", "§4 stale_time is checked before the state the request needs")
def _():
    base_world()
    advance(10)
    st(P("/releases", {"package": "libz", "version": "1.0.0", "day": 5}, FEED), 409, "stale_time")      # not already_released
    st(P("/advisories", dict(A1, day=5), FEED), 409, "stale_time")                                       # not already_exists
    st(scan_raw("d1", [("libz", "9.9.9")], day=5), 409, "stale_time")                                    # not unknown_release
    st(P("/advisories/A1/exploited", {"day": 10}, FEED), 200)
    st(P("/advisories/A1/exploited", {"day": 5}, FEED), 409, "stale_time")                               # not already_exploited
    st(plan(10, 1), 201)
    st(P("/plans", {"day": 9, "slots": 1}, OPS), 409, "stale_time")
    st(P("/plans", {"day": 10, "slots": 1}, OPS), 409, "already_planned")


# ---------------------------------------------------------------- validation
@check("val.malformed_body", "§4 A malformed body ... is 422 validation_failed")
def _():
    base_world()
    for k, (path, tok, _b) in VALID.items():
        for raw in (b"", b"{", b'{"day":', b"[]", b"null", b'"x"', b"12", b"{\"day\": 0,}"):
            r = P(path, None, tok, raw=raw)
            st(r, 422, "validation_failed", f"{k} raw={raw!r}")
    for k, (path, tok, _b) in VALID.items():
        st(P(path, {}, tok), 422, "validation_failed", f"{k} empty object")


def mutations(body):
    out = []
    for k in body:
        d = dict(body); del d[k]; out.append((f"missing {k}", d))
        for name, bad in (("null", None), ("list", []), ("dict", {}), ("str", "x"), ("float", 1.5), ("bool", True), ("negnum", -1)):
            v = body[k]
            same = {"null": v is None, "list": v == [], "dict": v == {}, "str": v == "x", "float": False, "bool": v is True, "negnum": v == -1}
            if same[name]:
                continue
            # a few of these may be legal for some fields (e.g. -1 never is for day/slots/criticality, but 'str' is for names)
            if name == "str" and isinstance(v, str):
                continue
            if name == "negnum" and not isinstance(v, int):
                continue
            if name == "negnum" and k not in ("day", "slots", "criticality", "severity", "likelihood"):
                continue
            d = dict(body); d[k] = bad; out.append((f"{k}={name}", d))
    d = dict(body); d["extra"] = 1; out.append(("unknown field", d))
    return out


@check("val.field_mutations", "§4 a missing field, a wrong type or a value out of range is 422; a field not named is 422")
def _():
    base_world()
    bad = []
    for k, (path, tok, body) in VALID.items():
        for label, b in mutations(body):
            if (k, label) in {("change", "missing criticality"), ("change", "missing windows"), ("scan", "packages=list")}:
                continue   # legal: at least one of criticality/windows; an empty packages list means runs nothing
            r = P(path, b, tok)
            if r.s != 422 or r.code != "validation_failed":
                bad.append((k, label, r.s, r.t[:60]))
    ok(not bad, f"{len(bad)} mutations not 422: {bad[:12]}")
    eq(summary()["day"], 0, "422s must not raise day")


@check("val.422_no_effect", "§3 highest day rises only with 200/201; §4 422 changes nothing")
def _():
    base_world()
    P("/releases", {"package": "q", "version": "1.0.0", "day": 99, "extra": 1}, FEED)
    P("/releases", {"package": "q", "version": "01.0.0", "day": 99}, FEED)
    P("/releases", {"package": "BAD NAME", "version": "1.0.0", "day": 99}, FEED)
    eq(summary()["day"], 0)
    st(scan_raw("d1", [("q", "1.0.0")]), 409, "unknown_release")
    rel("zz", "1.0.0", day=3)  # day 3 still acceptable


@check("val.nested_unknown_fields", "§4 an object inside the body with a field that is not named for it is 422")
def _():
    base_world()
    b = copy.deepcopy(VALID["advisory"][2]); b["ranges"][0]["x"] = 1
    st(P("/advisories", b, FEED), 422, "validation_failed")
    b = copy.deepcopy(VALID["scan"][2]); b["packages"][0]["extra"] = 1
    st(P("/deployments/d1/scans", b, SCAN), 422, "validation_failed")
    b = copy.deepcopy(VALID["scan"][2]); b["packages"] = "x"
    st(P("/deployments/d1/scans", b, SCAN), 422, "validation_failed")
    b = copy.deepcopy(VALID["scan"][2]); b["packages"][0] = "libz"
    st(P("/deployments/d1/scans", b, SCAN), 422, "validation_failed")
    b = copy.deepcopy(VALID["advisory"][2]); b["ranges"] = [None]
    st(P("/advisories", b, FEED), 422, "validation_failed")
    b = copy.deepcopy(VALID["advisory"][2]); b["ranges"] = [{"introduced": "1.0.0"}]
    r = P("/advisories", b, FEED)
    ok(r.s in (201, 422), f"range with one key: {r}")


GOOD_V = ["0.0.0", "1.2.3", "10.20.30", "999999999.999999999.999999999", "0.10.0", "100.0.0"]
BAD_V = ["1.2", "1", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.x", "v1.2.3", " 1.2.3", "1.2.3 ", "1.2.3-rc1", "1.2.3+b",
         "1234567890.0.0", "0.1234567890.0", "0.0.1234567890", "-1.0.0", "1.-2.3", "", "1..3", ".1.2", "1.2.", "1.2.3\n", "１.2.3", "00.0.0", "1.2.3a"]


@check("val.version_format", "§3 A version is MAJOR.MINOR.PATCH ... no leading zero ... other text is 422")
def _():
    setup()
    for v in GOOD_V:
        rel("vpkg", v)
    bad = []
    for v in BAD_V:
        r = P("/releases", {"package": "vpkg", "version": v, "day": 0}, FEED)
        if r.s != 422:
            bad.append((v, r.s))
        r = scan_raw("d1", [("vpkg", v)])
        if r.s != 422:
            bad.append(("scan", v, r.s))
        r = P("/advisories", {"advisory_id": "VA", "package": "vpkg", "ranges": [rng(v, None)], "severity": 1, "likelihood": 1, "day": 0}, FEED)
        if r.s != 422:
            bad.append(("adv-intro", v, r.s))
        r = P("/advisories", {"advisory_id": "VA", "package": "vpkg", "ranges": [rng(None, v)], "severity": 1, "likelihood": 1, "day": 0}, FEED)
        if r.s != 422:
            bad.append(("adv-fixed", v, r.s))
    for v in (1, 1.2, True, ["1.2.3"], {"a": 1}):
        r = P("/releases", {"package": "vpkg", "version": v, "day": 0}, FEED)
        if r.s != 422:
            bad.append((v, r.s))
    ok(not bad, f"bad versions accepted: {bad}")


@check("val.package_names", "§3 A package name matches ^[a-z0-9][a-z0-9-]{0,63}$")
def _():
    setup()
    for n in ["a", "0", "a-b", "0a", "a" * 64, "a-" * 31 + "a", "libz", "9" * 64]:
        rel(n, "1.0.0")
    bad = []
    for n in ["", "A", "-a", "a_b", "a.b", "a b", "a" * 65, "é", "a/b", "a\n", "aB", " a", "a ", "-"]:
        r = P("/releases", {"package": n, "version": "1.0.0", "day": 0}, FEED)
        if r.s != 422:
            bad.append((n, r.s))
        r = P("/advisories", {"advisory_id": "NN", "package": n, "ranges": [rng()], "severity": 1, "likelihood": 1, "day": 0}, FEED)
        if r.s != 422:
            bad.append(("adv", n, r.s))
    ok(not bad, f"bad names accepted: {bad}")


@check("val.ids", "§3 Ids match ^[A-Za-z0-9_.:-]{1,64}$")
def _():
    setup()
    for n in ["a", "A1", "a.b:c_d-e", "X" * 64, "9", "-", "..", ":"]:
        adv(n, "libz", [rng()])
    bad = []
    for n in ["", "a b", "a/b", "X" * 65, "é", "a#", "a\n", "a@b", "a+b"]:
        r = P("/advisories", {"advisory_id": n, "package": "libz", "ranges": [rng()], "severity": 1, "likelihood": 1, "day": 0}, FEED)
        if r.s != 422:
            bad.append((n, r.s))
    ok(not bad, f"bad ids accepted: {bad}")


@check("val.ranges", "§3/§7 ranges holds 1 to 10 ranges; introduced older than fixed when both set; null allowed")
def _():
    setup()
    def a(i, ranges, status):
        st(P("/advisories", {"advisory_id": i, "package": "libz", "ranges": ranges, "severity": 1, "likelihood": 1, "day": 0}, FEED), status, "validation_failed" if status == 422 else None, i)
    a("r0", [], 422)
    a("r1", [rng()], 201)
    a("r10", [rng(f"{n}.0.0", f"{n}.5.0") for n in range(10)], 201)
    a("r11", [rng(f"{n}.0.0", f"{n}.5.0") for n in range(11)], 422)
    a("re", [rng("1.2.0", "1.2.0")], 422)
    a("rg", [rng("1.3.0", "1.2.0")], 422)
    a("rgm", [rng("1.10.0", "1.9.0")], 422)
    a("rok", [rng("1.9.0", "1.10.0")], 201)
    a("rin", [rng("1.0.0", None)], 201)
    a("rfx", [rng(None, "1.0.0")], 201)
    a("rmix", [rng("2.0.0", "1.0.0"), rng()], 422)
    a("rstr", "x", 422)
    a("rnn", [rng()] * 3, 201)


@check("val.severity_likelihood", "§7 severity is an integer 0..100; likelihood an integer 0..1000")
def _():
    setup()
    def a(i, sev, lik, status):
        st(P("/advisories", {"advisory_id": i, "package": "libz", "ranges": [rng()], "severity": sev, "likelihood": lik, "day": 0}, FEED), status, "validation_failed" if status == 422 else None, i)
    a("s0", 0, 0, 201); a("s100", 100, 1000, 201)
    for i, (s, l) in enumerate([(-1, 5), (101, 5), (5, -1), (5, 1001), (5.5, 5), (5, 5.5), ("5", 5), (5, "5"), (None, 5), (5, None), (True, 5)]):
        a(f"b{i}", s, l, 422)


@check("val.day_field", "§3 Every request that changes state carries day, an integer 0 or more")
def _():
    base_world()
    for path, tok, body in VALID.values():
        for bad in (-1, "3", 1.5, None, True, [], 10**30 if False else -5):
            b = dict(body); b["day"] = bad
            st(P(path, b, tok), 422, "validation_failed", f"{path} day={bad!r}")
    for path, tok, body in VALID.values():
        b = dict(body); del b["day"]
        st(P(path, b, tok), 422, "validation_failed", f"{path} no day")


@check("val.query_and_path_ids_404", "§4 An unknown id in a path is 404 not_found")
def _():
    base_world()
    st(G("/advisories/nope"), 404, "not_found")
    st(P("/advisories/nope/exploited", {"day": 0}, FEED), 404, "not_found")
    st(P("/deployments/nope/scans", {"day": 0, "packages": []}, SCAN), 404, "not_found")
    st(P("/deployments/nope/changes", {"day": 0, "criticality": 1}, OPS), 404, "not_found")
    st(G("/deployments/D1"), 404, "not_found")  # ids are case-sensitive
    st(G("/advisories/a1"), 404, "not_found")


# ---------------------------------------------------------------- days
@check("days.stale", "§3 A request whose day is lower than the highest day accepted is 409 stale_time, changing nothing")
def _():
    base_world()
    rel("p1", "1.0.0", day=10)
    st(P("/releases", {"package": "p2", "version": "1.0.0", "day": 9}, FEED), 409, "stale_time")
    st(scan_raw("d1", [("libz", "1.0.0")], day=9), 409, "stale_time")
    st(P("/deployments/d1/changes", {"day": 9, "criticality": 5}, OPS), 409, "stale_time")
    st(P("/tokens", {"team_id": "t1", "token": "z1", "day": 9}, OPS), 409, "stale_time")
    st(P("/plans", {"day": 9, "slots": 1}, OPS), 409, "stale_time")
    st(P("/advisories", dict(A1, advisory_id="Q", day=9), FEED), 409, "stale_time")
    st(P("/advisories/A1/exploited", {"day": 9}, FEED), 409, "stale_time")
    d = G("/deployments/d1").j["deployment"]
    eq(d["packages"], [], "stale scan applied?"); eq(d["criticality"], 3, "stale change applied?")
    st(G("/advisories/Q"), 404, "not_found")
    st(G("/deployments/d1", T1), 200)           # old team token still valid after stale token change
    st(P("/releases", {"package": "p2", "version": "1.0.0", "day": 10}, FEED), 201)  # equal day accepted
    eq(summary()["day"], 10)


@check("days.only_200_201_raise", "§3 The highest accepted day rises only with a 200 or 201 response")
def _():
    base_world()
    st(P("/releases", {"package": "libz", "version": "1.0.0", "day": 40}, FEED), 409, "already_released")
    st(P("/advisories", dict(A1, day=41), FEED), 409, "already_exists")
    st(scan_raw("d1", [("libz", "7.7.7")], day=42), 409, "unknown_release")
    st(P("/advisories/zzz/exploited", {"day": 43}, FEED), 404)
    st(P("/plans", {"day": 44, "slots": -1}, OPS), 422)
    st(P("/deployments/d1/changes", {"day": 45}, OPS), 422)
    st(P("/releases", {"package": "libz", "version": "1.0.0", "day": 46}, T1), 403)
    st(P("/tokens", {"team_id": "nope", "token": "zz", "day": 47}, OPS), 404)
    eq(summary()["day"], 0, "refusals raised the day")
    advance(3)
    eq(summary()["day"], 3)
    st(P("/advisories/A1/exploited", {"day": 8}, FEED), 200)
    st(P("/advisories/A1/exploited", {"day": 12}, FEED), 409, "already_exploited")
    eq(summary()["day"], 8, "409 already_exploited raised day")
    advance(8)   # equal day still fine
    st(P("/releases", {"package": "libz", "version": "1.0.0", "day": 7}, FEED), 409, "stale_time")


@check("days.each_state_changer_raises", "§3 day rises with each successful state change")
def _():
    base_world()
    scan("d1", [("libz", "1.0.0")], day=2); eq(summary()["day"], 2)
    st(P("/deployments/d1/changes", {"day": 4, "criticality": 4}, OPS), 200); eq(summary()["day"], 4)
    st(P("/tokens", {"team_id": "t2", "token": "t2new", "day": 6}, OPS), 200); eq(summary()["day"], 6)
    st(P("/advisories", dict(A1, advisory_id="B", day=8), FEED), 201); eq(summary()["day"], 8)
    st(P("/advisories/B/exploited", {"day": 10}, FEED), 200); eq(summary()["day"], 10)
    plan(12, 0); eq(summary()["day"], 12)
    st(P("/releases", {"package": "k", "version": "1.0.0", "day": 14}, FEED), 201); eq(summary()["day"], 14)


@check("days.large_day", "§3 days are integers, arithmetic exact")
def _():
    base_world()
    big = 10**12
    rel("big", "1.0.0", day=big)
    eq(summary()["day"], big)
    adv("BIGA", "big", [rng()], 95, 10, day=big)
    scan("d3", [("big", "1.0.0")], day=big)
    e = [x for x in allexp() if x["advisory_id"] == "BIGA"][0]
    eq(e["opened_day"], big); eq(e["fix_by"], big + 7)


# ---------------------------------------------------------------- releases / advisories
@check("rel.basic", "§6 201 {release}; package exists once released; releasing again is 409 already_released")
def _():
    setup()
    r = P("/releases", {"package": "libz", "version": "1.2.0", "day": 0}, FEED)
    st(r, 201); eq(r.j, {"release": {"package": "libz", "version": "1.2.0", "day": 0}})
    st(P("/releases", {"package": "libz", "version": "1.2.0", "day": 0}, FEED), 409, "already_released")
    st(P("/releases", {"package": "libz", "version": "1.2.0", "day": 5}, FEED), 409, "already_released")
    rel("libz", "1.3.0"); rel("other", "1.2.0")
    scan("d1", [("libz", "1.2.0"), ("other", "1.2.0")])
    st(scan_raw("d1", [("never", "1.0.0")]), 409, "unknown_release")


@check("adv.basic", "§7 advisory 201 shape; package need not be released; GET ops-only; 409 already_exists")
def _():
    setup()
    r = P("/advisories", A1, FEED)
    st(r, 201)
    eq(r.j, {"advisory": {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                          "severity": 75, "likelihood": 120, "published_day": 0, "exploited_day": None}})
    r = G("/advisories/A1"); st(r, 200)
    eq(r.j["advisory"]["advisory_id"], "A1")
    st(P("/advisories", dict(A1, severity=1), FEED), 409, "already_exists")
    st(P("/advisories", A1, FEED), 409, "already_exists")


@check("adv.published_day_and_exploit", "§7 published_day = day; flag sets exploited_day; second flag is 409 already_exploited")
def _():
    setup()
    adv("A1", "libz", [rng()], 75, 120, day=3)
    eq(G("/advisories/A1").j["advisory"]["published_day"], 3)
    r = P("/advisories/A1/exploited", {"day": 9}, FEED); st(r, 200)
    eq(r.j["advisory"]["exploited_day"], 9); eq(r.j["advisory"]["advisory_id"], "A1")
    eq(G("/advisories/A1").j["advisory"]["exploited_day"], 9)
    st(P("/advisories/A1/exploited", {"day": 9}, FEED), 409, "already_exploited")
    st(P("/advisories/A1/exploited", {"day": 20}, FEED), 409, "already_exploited")
    eq(G("/advisories/A1").j["advisory"]["exploited_day"], 9)


@check("adv.ranges_roundtrip", "§7 ranges returned as given")
def _():
    setup()
    rs = [rng("1.0.0", "1.2.0"), rng(None, "0.5.0"), rng("3.0.0", None)]
    r = adv("AR", "libz", rs, 1, 1)
    eq(r.j["advisory"]["ranges"], rs)


# ---------------------------------------------------------------- tokens
@check("tok.team", "§5 POST /tokens: new token acts as the team; old one unknown; answer omits token")
def _():
    base_world()
    r = P("/tokens", {"team_id": "t1", "token": "t1-new", "day": 12}, OPS)
    st(r, 200); eq(r.j, {"token": {"team_id": "t1", "day": 12}})
    ok("t1-new" not in r.t, "token echoed")
    st(G("/deployments/d1", T1), 401, "unauthenticated")
    st(G("/deployments/d1", "t1-new"), 200)
    st(G("/deployments/d3", "t1-new"), 404)
    st(G("/deployments/d3", T2), 200)
    r = P("/tokens", {"team_id": "t1", "token": "t1-newer", "day": 12}, OPS); st(r, 200)
    st(G("/deployments/d1", "t1-new"), 401)
    st(G("/deployments/d1", "t1-newer"), 200)


@check("tok.roles", "§5 ops gives the feed or the scanner a new token (role)")
def _():
    base_world()
    r = P("/tokens", {"role": "feed", "token": "feed2", "day": 1}, OPS); st(r, 200)
    eq(r.j, {"token": {"role": "feed", "day": 1}})
    st(P("/releases", {"package": "x", "version": "1.0.0", "day": 1}, FEED), 401)
    st(P("/releases", {"package": "x", "version": "1.0.0", "day": 1}, "feed2"), 201)
    r = P("/tokens", {"role": "scanner", "token": "scan2", "day": 2}, OPS); st(r, 200)
    eq(r.j, {"token": {"role": "scanner", "day": 2}})
    st(scan_raw("d1", [], 2), 401)
    st(P("/deployments/d1/scans", {"day": 2, "packages": []}, "scan2"), 200)
    st(P("/releases", {"package": "y", "version": "1.0.0", "day": 2}, "scan2"), 403)


@check("tok.taken", "§5 A token that any caller holds or has held is 409 token_taken")
def _():
    base_world()
    for t in (OPS, FEED, SCAN, T1, T2):
        st(P("/tokens", {"team_id": "t1", "token": t, "day": 0}, OPS), 409, "token_taken", t)
        st(P("/tokens", {"role": "scanner", "token": t, "day": 0}, OPS), 409, "token_taken", t)
    st(P("/tokens", {"team_id": "t1", "token": "A", "day": 0}, OPS), 200)
    st(P("/tokens", {"team_id": "t2", "token": "A", "day": 0}, OPS), 409, "token_taken")
    st(P("/tokens", {"team_id": "t1", "token": "B", "day": 0}, OPS), 200)
    # A is now a token that was held in the past
    st(P("/tokens", {"team_id": "t1", "token": "A", "day": 0}, OPS), 409, "token_taken")
    st(P("/tokens", {"role": "feed", "token": "A", "day": 0}, OPS), 409, "token_taken")
    st(P("/tokens", {"team_id": "t2", "token": T1, "day": 0}, OPS), 409, "token_taken")  # replaced token T1 was held
    st(G("/deployments/d1", "A"), 401)


@check("tok.validation", "§5 body names exactly one of role and team_id; anything else is 422; unknown team 404")
def _():
    base_world()
    bad = [{"team_id": "t1", "role": "feed", "token": "x1", "day": 0}, {"token": "x1", "day": 0},
           {"role": "ops", "token": "x1", "day": 0}, {"role": "team", "token": "x1", "day": 0},
           {"role": "admin", "token": "x1", "day": 0}, {"role": "", "token": "x1", "day": 0},
           {"team_id": "t1", "token": "", "day": 0}, {"team_id": "t1", "token": 5, "day": 0},
           {"team_id": "t1", "token": None, "day": 0}, {"team_id": 5, "token": "x1", "day": 0},
           {"role": 5, "token": "x1", "day": 0}, {"team_id": "t1", "day": 0}, {"team_id": "t1", "token": "x1"},
           {"team_id": "t1", "token": "x1", "day": 0, "role": None}, {"team_id": "t1", "feed": True, "token": "x1", "day": 0}]
    for b in bad:
        st(P("/tokens", b, OPS), 422, "validation_failed", str(b))
    st(P("/tokens", {"team_id": "nope", "token": "x1", "day": 0}, OPS), 404, "not_found")
    st(G("/deployments/d1", T1), 200)  # nothing changed
    eq(summary()["day"], 0)


# ---------------------------------------------------------------- idempotency
IDEM = {
    "release": lambda: ("/releases", {"package": "idp", "version": "1.0.0", "day": 0}, FEED),
    "advisory": lambda: ("/advisories", dict(A1, advisory_id="IDA", package="idp"), FEED),
    "exploited": lambda: ("/advisories/A1/exploited", {"day": 0}, FEED),
    "scan": lambda: ("/deployments/d1/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN),
    "change": lambda: ("/deployments/d1/changes", {"day": 0, "criticality": 4}, OPS),
    "token": lambda: ("/tokens", {"team_id": "t2", "token": "idtok", "day": 0}, OPS),
    "plan": lambda: ("/plans", {"day": 0, "slots": 3}, OPS),
}


@check("idem.required", "§12 an Idempotency-Key header of 1 to 200 characters is required on the listed POSTs; missing or invalid is 422")
def _():
    base_world()
    bad = []
    for k, f in IDEM.items():
        path, body, tok = f()
        r = P(path, body, tok, key=None)
        if r.s != 422 or r.code != "validation_failed":
            bad.append((k, "missing", r.s))
        r = P(path, body, tok, key="x" * 201)
        if r.s != 422:
            bad.append((k, "201 chars", r.s))
        r = P(path, body, tok, key="")
        if r.s != 422:
            bad.append((k, "empty", r.s))
    ok(not bad, f"idempotency header validation: {bad}")
    eq(summary()["day"], 0)
    for k, f in IDEM.items():   # missing key must change nothing: now legit keys succeed
        pass
    path, body, tok = IDEM["release"]()
    st(P(path, body, tok, key="x" * 200), 201)
    path, body, tok = IDEM["plan"]()
    st(P(path, body, tok, key="y"), 201)


@check("idem.replay_same_response", "§12 same key and body returns the first response again, status and body, and changes nothing")
def _():
    base_world()
    for k, f in IDEM.items():
        path, body, tok = f()
        key = "rk-" + k
        r1 = P(path, body, tok, key=key)
        ok(r1.s in (200, 201), f"{k} first {r1}")
        r2 = P(path, body, tok, key=key)
        eq((r2.s, r2.j), (r1.s, r1.j), f"{k} replay")
        r3 = P(path, dict(reversed(list(body.items()))), tok, key=key)  # same content, other key order
        eq((r3.s, r3.j), (r1.s, r1.j), f"{k} replay reordered keys")


@check("idem.no_second_effect", "§12 no second release, advisory, scan, change or plan")
def _():
    base_world()
    k = "ne1"
    body = {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}
    r1 = P("/deployments/d1/scans", body, SCAN, key=k); st(r1, 200)
    scan("d1", [("libz", "1.2.0")])                     # a different key moves the deployment on
    r2 = P("/deployments/d1/scans", body, SCAN, key=k)  # replay must not roll it back
    eq((r2.s, r2.j), (r1.s, r1.j))
    eq(G("/deployments/d1").j["deployment"]["packages"], [{"package": "libz", "version": "1.2.0"}], "replay reapplied scan")
    r1 = P("/deployments/d1/changes", {"day": 0, "criticality": 5}, OPS, key="ne2"); st(r1, 200)
    st(P("/deployments/d1/changes", {"day": 0, "criticality": 2}, OPS), 200)
    eq(P("/deployments/d1/changes", {"day": 0, "criticality": 5}, OPS, key="ne2").j, r1.j)
    eq(G("/deployments/d1").j["deployment"]["criticality"], 2, "replay reapplied change")
    r1 = P("/plans", {"day": 3, "slots": 4}, OPS, key="ne3"); st(r1, 201)
    r2 = P("/plans", {"day": 3, "slots": 4}, OPS, key="ne3"); eq((r2.s, r2.j), (r1.s, r1.j))
    st(P("/plans", {"day": 3, "slots": 4}, OPS), 409, "already_planned")
    r1 = P("/releases", {"package": "zz", "version": "1.0.0", "day": 3}, FEED, key="ne4"); st(r1, 201)
    r2 = P("/releases", {"package": "zz", "version": "1.0.0", "day": 3}, FEED, key="ne4"); eq((r2.s, r2.j), (201, r1.j))
    r1 = P("/tokens", {"team_id": "t2", "token": "ne5tok", "day": 3}, OPS, key="ne5"); st(r1, 200)
    r2 = P("/tokens", {"team_id": "t2", "token": "ne5tok", "day": 3}, OPS, key="ne5"); eq((r2.s, r2.j), (200, r1.j))
    st(G("/deployments/d3", "ne5tok"), 200)


@check("idem.refusal_replayed", "§12 That includes a first response that was a refusal")
def _():
    base_world()
    r1 = P("/deployments/d1/scans", {"day": 0, "packages": [{"package": "late", "version": "1.0.0"}]}, SCAN, key="rf1")
    st(r1, 409, "unknown_release")
    rel("late", "1.0.0")
    r2 = P("/deployments/d1/scans", {"day": 0, "packages": [{"package": "late", "version": "1.0.0"}]}, SCAN, key="rf1")
    eq((r2.s, r2.j), (r1.s, r1.j), "refusal not replayed")
    eq(G("/deployments/d1").j["deployment"]["packages"], [])
    # an advisory refusal
    r1 = P("/advisories", A1, FEED, key="rf2"); st(r1, 409, "already_exists")
    r2 = P("/advisories", A1, FEED, key="rf2"); eq((r2.s, r2.j), (409, r1.j))
    # token_taken refusal, then the holder's token... still the same refusal
    r1 = P("/tokens", {"team_id": "t1", "token": FEED, "day": 0}, OPS, key="rf3"); st(r1, 409, "token_taken")
    r2 = P("/tokens", {"team_id": "t1", "token": FEED, "day": 0}, OPS, key="rf3"); eq((r2.s, r2.j), (409, r1.j))


@check("idem.reuse_409", "§12 same key with a different body or on a different path is 409 idempotency_key_reuse")
def _():
    base_world()
    k = "ru1"
    st(P("/releases", {"package": "r1", "version": "1.0.0", "day": 0}, FEED, key=k), 201)
    st(P("/releases", {"package": "r1", "version": "1.0.1", "day": 0}, FEED, key=k), 409, "idempotency_key_reuse")
    st(P("/releases", {"package": "r1", "version": "1.0.0", "day": 1}, FEED, key=k), 409, "idempotency_key_reuse")
    st(P("/advisories", dict(A1, advisory_id="Q"), FEED, key=k), 409, "idempotency_key_reuse")
    b = {"day": 0, "packages": []}
    st(P("/deployments/d1/scans", b, SCAN, key="ru2"), 200)
    st(P("/deployments/d2/scans", b, SCAN, key="ru2"), 409, "idempotency_key_reuse")
    st(P("/deployments/d1/scans", b, SCAN, key="ru2"), 200)
    # reuse with a refusal first response
    st(P("/releases", {"package": "r1", "version": "1.0.0", "day": 0}, FEED, key="ru3"), 409, "already_released")
    st(P("/releases", {"package": "r1", "version": "2.0.0", "day": 0}, FEED, key="ru3"), 409, "idempotency_key_reuse")
    eq(G("/deployments/d1").j["deployment"]["last_scan_day"], 0)
    st(scan_raw("d1", [("r1", "2.0.0")]), 409, "unknown_release")  # 2.0.0 was never released


@check("idem.scoped_per_caller", "§12 Keys are scoped to the caller")
def _():
    base_world()
    k = "shared-key"
    st(P("/releases", {"package": "s1", "version": "1.0.0", "day": 0}, FEED, key=k), 201)
    st(P("/deployments/d1/scans", {"day": 0, "packages": []}, SCAN, key=k), 200)     # other caller, same key text
    st(P("/plans", {"day": 0, "slots": 1}, OPS, key=k), 201)
    st(P("/releases", {"package": "s1", "version": "1.0.0", "day": 0}, FEED, key=k), 201)  # still replays
    st(P("/plans", {"day": 0, "slots": 1}, OPS, key=k), 201)


@check("idem.survives_token_change", "§12 a caller keeps its keys when it gets a new token")
def _():
    base_world()
    r1 = P("/releases", {"package": "tk", "version": "1.0.0", "day": 0}, FEED, key="tk1"); st(r1, 201)
    st(P("/tokens", {"role": "feed", "token": "feed-new", "day": 0}, OPS), 200)
    r2 = P("/releases", {"package": "tk", "version": "1.0.0", "day": 0}, "feed-new", key="tk1")
    eq((r2.s, r2.j), (r1.s, r1.j), "replay after token change")
    st(P("/releases", {"package": "tk", "version": "2.0.0", "day": 0}, "feed-new", key="tk1"), 409, "idempotency_key_reuse")
    st(P("/releases", {"package": "tk", "version": "1.0.0", "day": 0}, FEED, key="tk1"), 401)
    # key stored by the team-less callers is not shared with the scanner
    st(P("/deployments/d1/scans", {"day": 0, "packages": []}, SCAN, key="tk1"), 200)


@check("idem.before_stale", "§12 A repeat is recognised before the stale_time check")
def _():
    base_world()
    r1 = P("/releases", {"package": "bs", "version": "1.0.0", "day": 2}, FEED, key="bs1"); st(r1, 201)
    r1b = P("/deployments/d1/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN, key="bs2"); st(r1b, 200)
    advance(30)
    r2 = P("/releases", {"package": "bs", "version": "1.0.0", "day": 2}, FEED, key="bs1")
    eq((r2.s, r2.j), (r1.s, r1.j), "retry of earlier request")
    r2 = P("/deployments/d1/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN, key="bs2")
    eq((r2.s, r2.j), (r1b.s, r1b.j))
    st(P("/releases", {"package": "bs", "version": "1.0.1", "day": 2}, FEED, key="bs1"), 409, "idempotency_key_reuse")
    st(P("/releases", {"package": "bs", "version": "1.0.2", "day": 2}, FEED, key="bs-new"), 409, "stale_time")


@check("idem.refused_stale_replayed", "§12 a stale_time refusal under a key is itself replayed")
def _():
    base_world()
    advance(10)
    r1 = P("/releases", {"package": "x", "version": "1.0.0", "day": 5}, FEED, key="st1"); st(r1, 409, "stale_time")
    advance(10)
    r2 = P("/releases", {"package": "x", "version": "1.0.0", "day": 5}, FEED, key="st1"); eq((r2.s, r2.j), (r1.s, r1.j))


@check("idem.key_chars", "§12 keys of 1 to 200 characters (any printable text)")
def _():
    base_world()
    for i, k in enumerate(["a", "k" * 200, "Key With Spaces", "ünï", "a/b?c=d&e", "0"]):
        try:
            r = P("/releases", {"package": f"kc{i}", "version": "1.0.0", "day": 0}, FEED, key=k)
        except Exception as e:  # unrepresentable header
            continue
        st(r, 201, msg=repr(k))


# ---------------------------------------------------------------- concurrency
@check("conc.same_key", "§12/§1 concurrent retries with one key make one release and all see the first response")
def _():
    base_world()
    def one(_):
        return P("/releases", {"package": "cc", "version": "1.0.0", "day": 0}, FEED, key="cc-key")
    with cf.ThreadPoolExecutor(30) as ex:
        rs = list(ex.map(one, range(30)))
    ok(all(r.s == 201 and r.j == rs[0].j for r in rs), f"statuses {[r.s for r in rs]}")
    st(P("/releases", {"package": "cc", "version": "1.0.0", "day": 0}, FEED), 409, "already_released")


@check("conc.one_winner_dup_release", "§6 concurrent identical releases with different keys: exactly one 201, rest 409 already_released")
def _():
    base_world()
    def one(_):
        return P("/releases", {"package": "cd", "version": "1.0.0", "day": 0}, FEED)
    with cf.ThreadPoolExecutor(40) as ex:
        rs = list(ex.map(one, range(40)))
    c = sorted(r.s for r in rs)
    eq(c.count(201), 1, str(c)); eq(c.count(409), 39, str(c))
    ok(all(r.code == "already_released" for r in rs if r.s == 409))


@check("conc.one_plan_per_day", "§10 concurrent plans for one day: exactly one 201, others 409 already_planned")
def _():
    base_world()
    def one(i):
        return P("/plans", {"day": 4, "slots": 1 + i}, OPS)
    with cf.ThreadPoolExecutor(30) as ex:
        rs = list(ex.map(one, range(30)))
    c = [r.s for r in rs]
    eq(c.count(201), 1, str(c)); eq(c.count(409), 29, str(c))
    ok(all(r.code == "already_planned" for r in rs if r.s == 409))


@check("conc.token_race", "§5 concurrent claims of one token: exactly one wins, others token_taken")
def _():
    base_world()
    def one(i):
        if i % 2:
            return P("/tokens", {"team_id": "t1", "token": "race", "day": 0}, OPS)
        return P("/tokens", {"team_id": "t2", "token": "race", "day": 0}, OPS)
    with cf.ThreadPoolExecutor(20) as ex:
        rs = list(ex.map(one, range(20)))
    c = [r.s for r in rs]
    eq(c.count(200), 1, str(c)); eq(c.count(409), 19, str(c))


@check("conc.stale_race", "§3 concurrent days: after all settle, highest = max accepted; a lower day is refused")
def _():
    base_world()
    days = list(range(1, 41))
    def one(d):
        return P("/releases", {"package": "cs", "version": f"0.0.{d}", "day": d}, FEED).s
    with cf.ThreadPoolExecutor(20) as ex:
        ss = list(ex.map(one, days))
    ok(all(s in (201, 409) for s in ss), str(ss))
    hi = summary()["day"]
    ok(hi == max(d for d, s in zip(days, ss) if s == 201), f"highest {hi} vs accepted")
    eq(hi, 40, "day 40 must be accepted (nothing is higher)")
    st(P("/releases", {"package": "cs", "version": "9.9.9", "day": 39}, FEED), 409, "stale_time")


@check("conc.reads_during_writes", "§2 50 concurrent requests each answer within 1 s")
def _():
    base_world()
    def one(i):
        if i % 3 == 0:
            return P("/releases", {"package": f"w{i}", "version": "1.0.0", "day": 0}, FEED)
        if i % 3 == 1:
            return G("/summary")
        return exposures()
    with cf.ThreadPoolExecutor(50) as ex:
        rs = list(ex.map(one, range(150)))
    ok(all(r.s in (200, 201) for r in rs), str([r.s for r in rs if r.s not in (200, 201)]))
    ok(max(r.dt for r in rs) < 1.0, f"slowest {max(r.dt for r in rs):.2f}s")


# ---------------------------------------------------------------- reset
@check("reset.basic", "§4 POST /_test/reset replaces all state and returns 204; day back to 0")
def _():
    base_world()
    advance(33)
    scan("d1", [("libz", "1.0.0")], 33)
    plan(34, 3)
    r = call("POST", "/_test/reset", body=cfg(deps=[{"deployment_id": "x1", "team_id": "t9", "criticality": 1, "windows": [6]}],
                                              teams=[{"team_id": "t9", "token": "nine"}]))
    st(r, 204); eq(r.t, "", "204 has a body")
    eq(summary(), {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
    st(G("/deployments/d1"), 404); st(G("/deployments/x1", "nine"), 200)
    st(G("/deployments/x1", T1), 401)
    st(G("/advisories/A1"), 404)
    eq(G("/deployments/x1").j["deployment"], {"deployment_id": "x1", "team_id": "t9", "criticality": 1, "windows": [6], "packages": [], "last_scan_day": None})
    rel("libz", "1.0.0", day=0)  # day 0 acceptable again; no leftover release
    st(P("/plans", {"day": 34, "slots": 1}, OPS), 201)  # no leftover plan
    st(P("/plans", {"day": 34, "slots": 1}, OPS), 409, "already_planned")


@check("reset.token_state", "§4/§5 reset restores the configured tokens; changed tokens forgotten and not 'taken'")
def _():
    base_world()
    st(P("/tokens", {"team_id": "t1", "token": "gone", "day": 0}, OPS), 200)
    setup()
    st(G("/deployments/d1", "gone"), 401); st(G("/deployments/d1", T1), 200)
    st(P("/tokens", {"team_id": "t1", "token": "gone", "day": 0}, OPS), 200)  # no longer taken after reset


@check("reset.idempotency_cleared", "§4 reset replaces all state, including remembered keys", soft=True)
def _():
    base_world()
    st(P("/releases", {"package": "kk", "version": "1.0.0", "day": 0}, FEED, key="persist-me"), 201)
    setup()
    st(P("/releases", {"package": "other", "version": "1.0.0", "day": 0}, FEED, key="persist-me"), 201)


def reset_bad_cases():
    good = cfg()
    def m(f):
        c = copy.deepcopy(good); f(c); return c
    yield "empty obj", {}
    yield "missing feed", m(lambda c: c.pop("feed_token"))
    yield "missing scanner", m(lambda c: c.pop("scanner_token"))
    yield "missing ops", m(lambda c: c.pop("ops_token"))
    yield "missing teams", m(lambda c: c.pop("teams"))
    yield "missing deployments", m(lambda c: c.pop("deployments"))
    yield "extra top", m(lambda c: c.update(extra=1))
    yield "extra team", m(lambda c: c["teams"][0].update(extra=1))
    yield "extra dep", m(lambda c: c["deployments"][0].update(extra=1))
    yield "dup team id", m(lambda c: c["teams"].append({"team_id": "t1", "token": "other"}))
    yield "dup team token", m(lambda c: c["teams"].append({"team_id": "t3", "token": T1}))
    yield "dup dep id", m(lambda c: c["deployments"].append(dict(c["deployments"][0])))
    yield "feed==ops", m(lambda c: c.update(feed_token=OPS))
    yield "feed==scanner", m(lambda c: c.update(scanner_token=FEED))
    yield "scanner==team", m(lambda c: c.update(scanner_token=T2))
    yield "empty token", m(lambda c: c.update(ops_token=""))
    yield "empty team token", m(lambda c: c["teams"][0].update(token=""))
    yield "nonstring token", m(lambda c: c.update(ops_token=5))
    yield "unknown team ref", m(lambda c: c["deployments"][0].update(team_id="ghost"))
    yield "crit 0", m(lambda c: c["deployments"][0].update(criticality=0))
    yield "crit 6", m(lambda c: c["deployments"][0].update(criticality=6))
    yield "crit str", m(lambda c: c["deployments"][0].update(criticality="3"))
    yield "crit float", m(lambda c: c["deployments"][0].update(criticality=2.5))
    yield "windows empty", m(lambda c: c["deployments"][0].update(windows=[]))
    yield "windows dup", m(lambda c: c["deployments"][0].update(windows=[1, 1]))
    yield "windows 7", m(lambda c: c["deployments"][0].update(windows=[7]))
    yield "windows -1", m(lambda c: c["deployments"][0].update(windows=[-1]))
    yield "windows str", m(lambda c: c["deployments"][0].update(windows=["1"]))
    yield "windows notlist", m(lambda c: c["deployments"][0].update(windows=3))
    yield "bad team id", m(lambda c: c["teams"][0].update(team_id="a b"))
    yield "bad dep id", m(lambda c: c["deployments"][0].update(deployment_id="d/1"))
    yield "teams notlist", m(lambda c: c.update(teams={}))
    yield "dep id missing", m(lambda c: c["deployments"][0].pop("deployment_id"))


@check("reset.invalid_changes_nothing", "§4 An invalid reset body is 422 validation_failed and changes nothing")
def _():
    base_world()
    advance(5)
    scan("d1", [("libz", "1.0.0")], 5)
    before = (summary(), G("/deployments/d1").j, allexp())
    bad = []
    for label, body in reset_bad_cases():
        r = call("POST", "/_test/reset", body=body)
        if r.s != 422 or r.code != "validation_failed":
            bad.append((label, r.s))
            setup(); base_world(); advance(5); scan("d1", [("libz", "1.0.0")], 5)
    for raw in (b"", b"{", b"[]", b"null"):
        r = call("POST", "/_test/reset", raw=raw)
        if r.s != 422:
            bad.append((raw, r.s))
    ok(not bad, f"invalid reset bodies not rejected: {bad}")
    after = (summary(), G("/deployments/d1").j, allexp())
    eq(after, before, "state changed by invalid reset")
    st(G("/deployments/d1", T1), 200)


@check("reset.valid_variants", "§4 ids unique non-empty strings; criticality 1..5; windows distinct 0..6")
def _():
    c = cfg(deps=[{"deployment_id": "w", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
                  {"deployment_id": "w2", "team_id": "t1", "criticality": 5, "windows": [6]}])
    st(call("POST", "/_test/reset", body=c), 204)
    st(call("POST", "/_test/reset", body=cfg(teams=[{"team_id": "A.b:c_d-1", "token": "tk with space"}],
                                          deps=[{"deployment_id": "D" * 64, "team_id": "A.b:c_d-1", "criticality": 5, "windows": [3]}])), 204)
    st(G("/deployments/" + "D" * 64, "tk with space"), 200)


# ---------------------------------------------------------------- unknown route / method
@check("misc.unknown_route", "§4 error shape on unknown path", soft=True)
def _():
    base_world()
    r = G("/nonexistent"); ok(r.s in (404, 405), str(r))
    r = call("DELETE", "/plans", tok=OPS); ok(r.s in (404, 405), str(r))


@check("misc.content_shapes", "§4 Errors are {error:{code,message}} with the status given")
def _():
    base_world()
    for r in (G("/summary", "x"), G("/deployments/zz"), P("/releases", {}, FEED), P("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED),
              P("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED), G("/summary", T1)):
        ok(isinstance(r.j, dict) and set(r.j) == {"error"} and set(r.j["error"]) == {"code", "message"}, str(r))
        ok(r.j["error"]["code"] and isinstance(r.j["error"]["message"], str))
