"""Checker library for Exposure stage 1 (stdlib only). Written from the requirement text alone."""
import json, os, sys, time, uuid, re, threading, itertools, traceback, http.client
from urllib.parse import urlparse, urlencode

BASE = os.environ.get("BASE", "http://127.0.0.1:8080")
FEED, SCAN, OPS, T1, T2 = "feed-tok", "scan-tok", "ops-tok", "team1-tok", "team2-tok"
SLOW = []          # requests slower than the per-request timeout
_tl = threading.local()
_ctr = itertools.count(1)
KEYED = re.compile(r"^/(releases|advisories|advisories/[^/]+/exploited|deployments/[^/]+/scans|deployments/[^/]+/changes|tokens|plans|yanks|freezes)$")


class CheckFail(Exception):
    pass


STRIP2 = bool(os.environ.get("S2STRIP"))     # run the stage-1 suite against stage 2/3: drop ecosystem "plain" from answers
STRIP3 = bool(os.environ.get("S3STRIP"))     # run the stage-1/2 suites against stage 3: drop `via` and an empty `requires`
STRIP = STRIP2 or STRIP3


def _strip(x):
    if isinstance(x, dict):
        return {k: _strip(v) for k, v in x.items() if not (STRIP2 and k == "ecosystem" and v == "plain") and not (STRIP3 and (k == "via" or (k == "requires" and v == [])))}
    if isinstance(x, list):
        return [_strip(v) for v in x]
    return x


class R:
    def __init__(s, status, text, dt):
        s.s, s.t, s.dt = status, text, dt
        try:
            s.j = json.loads(text) if text else None
            if STRIP:
                s.j = _strip(s.j)
        except Exception:
            s.j = None

    @property
    def code(s):
        try:
            return s.j["error"]["code"]
        except Exception:
            return None

    def __repr__(s):
        return f"<{s.s} {s.t[:300]}>"


def _conn():
    c = getattr(_tl, "c", None)
    if c is None:
        u = urlparse(BASE)
        c = http.client.HTTPConnection(u.hostname, u.port, timeout=30)
        _tl.c = c
    return c


def call(method, path, body=None, tok=None, key="AUTO", raw=None, headers=None, noauth=False):
    h = {}
    data = None
    if raw is not None:
        data = raw if isinstance(raw, bytes) else raw.encode()
        h["Content-Type"] = "application/json"
    elif body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    if tok and not noauth:
        h["Authorization"] = "Bearer " + tok
    if method == "POST" and key == "AUTO" and KEYED.match(path.split("?")[0]):
        key = "k-" + uuid.uuid4().hex
    if key not in (None, "AUTO", False):
        h["Idempotency-Key"] = key
    if headers:
        h.update(headers)
    for attempt in (0, 1):
        c = _conn()
        t0 = time.time()
        try:
            c.request(method, path, body=data, headers=h)
            resp = c.getresponse()
            text = resp.read().decode("utf-8", "replace")
            dt = time.time() - t0
            r = R(resp.status, text, dt)
            lim = 10 if path in ("/_test/reset", "/_test/import") else 1.0
            if dt > lim:
                SLOW.append((method, path, round(dt, 3)))
            return r
        except (http.client.HTTPException, ConnectionError, OSError):
            c.close()
            _tl.c = None
            if attempt:
                raise
    raise RuntimeError("unreachable")


def G(path, tok=OPS, **kw):
    return call("GET", path, tok=tok, **kw)


def P(path, body, tok, key="AUTO", **kw):
    return call("POST", path, body=body, tok=tok, key=key, **kw)


# ------------------------------------------------------------------ assertions
def ok(cond, msg="assertion failed"):
    if not cond:
        raise CheckFail(msg)


def eq(a, b, msg=""):
    if a != b:
        raise CheckFail(f"{msg} expected {b!r} got {a!r}")


def st(r, status, code=None, msg=""):
    if r.s != status or (code is not None and r.code != code):
        raise CheckFail(f"{msg} expected {status} {code or ''} got {r.s} {r.t[:300]}")
    if code is not None:
        e = r.j.get("error") if isinstance(r.j, dict) else None
        if not (isinstance(e, dict) and set(e) == {"code", "message"} and isinstance(e["message"], str)):
            raise CheckFail(f"{msg} bad error shape {r.t[:200]}")
    return r


# ------------------------------------------------------------------ world helpers
def cfg(extra_deps=(), teams=None, deps=None):
    teams = teams or [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}]
    deps = deps or [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [1]},
        {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ]
    return {"teams": teams, "deployments": list(deps) + list(extra_deps),
            "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}


def setup(**kw):
    c = cfg(**kw)
    st(call("POST", "/_test/reset", body=c), 204, msg="reset")
    return c


def vkey(v):
    return tuple(int(x) for x in v.split("."))


_tick = itertools.count(1)


def rel(pkg, ver, day=0, tok=FEED, status=201):
    r = P("/releases", {"package": pkg, "version": ver, "day": day}, tok)
    st(r, status)
    return r


def adv(aid, pkg, ranges, sev=50, lik=100, day=0, status=201):
    r = P("/advisories", {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev,
                          "likelihood": lik, "day": day}, FEED)
    st(r, status)
    return r


def rng(i=None, f=None):
    return {"introduced": i, "fixed": f}


def scan(dep, pkgs, day=0, status=200):
    r = P(f"/deployments/{dep}/scans", {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]}, SCAN)
    st(r, status)
    return r


def exposures(tok=OPS, **q):
    p = "/exposures" + ("?" + urlencode(q) if q else "")
    return G(p, tok)


def allexp(tok=OPS, **q):
    out, after = [], None
    while True:
        qq = dict(q, limit=500)
        if after:
            qq["after"] = after
        r = exposures(tok, **qq)
        st(r, 200)
        out += r.j["exposures"]
        if not r.j["has_more"]:
            return out
        after = out[-1]["deployment_id"] + "/" + out[-1]["advisory_id"]


def summary():
    r = G("/summary")
    st(r, 200)
    return r.j


def advance(day):
    """Raise the highest accepted day to `day` through a release of a throwaway package."""
    n = next(_tick)
    rel("tick", f"0.{n}.{day}", day)


def plan(day, slots, status=201):
    r = P("/plans", {"day": day, "slots": slots}, OPS)
    st(r, status)
    return r


def run_checks(registry, only=None, soft_only=False):
    results = []
    for name, req, soft, fn in registry:
        if only and not any(o in name for o in only):
            continue
        t0 = time.time()
        try:
            fn()
            res = "PASS"
            detail = ""
        except CheckFail as e:
            res, detail = ("WARN" if soft else "FAIL"), str(e)
        except Exception as e:
            res, detail = ("WARN" if soft else "FAIL"), "".join(traceback.format_exception_only(type(e), e)).strip() + " " + traceback.format_exc()[-400:]
        results.append({"name": name, "req": req, "result": res, "detail": detail, "secs": round(time.time() - t0, 2)})
        print(f"{res:5} {name}  [{req[:70]}]" + (f"\n        {detail[:600]}" if detail else ""), flush=True)
    return results
