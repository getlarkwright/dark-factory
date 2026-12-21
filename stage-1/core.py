"""Exposure service: state, validation and request handling (no HTTP, no disk)."""
from __future__ import annotations

import functools
import json
import re
from bisect import insort

import exposures
import planner

ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
VER_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
ROLES = ("feed", "scanner", "ops")


class Refusal(Exception):
    def __init__(self, status: int, code: str, message: str = ""):
        super().__init__(message or code)
        self.status, self.code, self.message = status, code, message or code


def bad(message: str):
    raise Refusal(422, "validation_failed", message)


def dumps(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# --- validators -------------------------------------------------------------------------------

def is_int(x) -> bool:
    return type(x) is int


def fields(x, required, optional=(), what="body"):
    if type(x) is not dict:
        bad(f"{what} must be an object")
    for k in x:
        if k not in required and k not in optional:
            bad(f"unknown field {k!r} in {what}")
    for k in required:
        if k not in x:
            bad(f"missing field {k!r} in {what}")
    return x


def v_day(x):
    if not is_int(x) or x < 0:
        bad("day must be an integer of 0 or more")
    return x


@functools.lru_cache(maxsize=None)
def _vtuple(text: str):
    m = VER_RE.fullmatch(text)
    return tuple(int(p) for p in m.groups()) if m else None


def vt(text: str):
    """Version text -> comparable tuple (already validated text)."""
    return _vtuple(text)


def v_version(x):
    if type(x) is not str or _vtuple(x) is None:
        bad("not a version")
    return x


def v_package(x):
    if type(x) is not str or not NAME_RE.fullmatch(x):
        bad("not a package name")
    return x


def v_id(x, what="id"):
    if type(x) is not str or not ID_RE.fullmatch(x):
        bad(f"{what} is not a valid id")
    return x


def v_criticality(x):
    if not is_int(x) or not 1 <= x <= 5:
        bad("criticality must be an integer from 1 to 5")
    return x


def v_windows(x):
    if type(x) is not list or not x or not all(is_int(w) and 0 <= w <= 6 for w in x) \
            or len(set(x)) != len(x):
        bad("windows must be a non-empty list of distinct integers from 0 to 6")
    return list(x)


def v_token(x):
    if type(x) is not str or not x:
        bad("token must be a non-empty string")
    return x


def v_ranges(x):
    if type(x) is not list or not 1 <= len(x) <= 10:
        bad("ranges must hold 1 to 10 ranges")
    out = []
    for r in x:
        fields(r, ("introduced", "fixed"), what="range")
        lo, hi = r["introduced"], r["fixed"]
        if lo is not None:
            v_version(lo)
        if hi is not None:
            v_version(hi)
        if lo is not None and hi is not None and not vt(lo) < vt(hi):
            bad("introduced must be older than fixed")
        out.append({"introduced": lo, "fixed": hi})
    return out


def parse_reset(body):
    """Validate a reset body; returns it normalised or raises Refusal 422."""
    fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens, team_ids, deployments = set(), set(), set()
    for name in ("feed_token", "scanner_token", "ops_token"):
        v_token(body[name])
        if body[name] in tokens:
            bad("tokens must be unique")
        tokens.add(body[name])
    if type(body["teams"]) is not list or type(body["deployments"]) is not list:
        bad("teams and deployments must be lists")
    teams = []
    for t in body["teams"]:
        fields(t, ("team_id", "token"), what="team")
        v_id(t["team_id"], "team_id")
        v_token(t["token"])
        if t["team_id"] in team_ids or t["token"] in tokens:
            bad("team ids and tokens must be unique")
        team_ids.add(t["team_id"])
        tokens.add(t["token"])
        teams.append({"team_id": t["team_id"], "token": t["token"]})
    deps = []
    for d in body["deployments"]:
        fields(d, ("deployment_id", "team_id", "criticality", "windows"), what="deployment")
        v_id(d["deployment_id"], "deployment_id")
        v_id(d["team_id"], "team_id")
        if d["deployment_id"] in deployments:
            bad("deployment ids must be unique")
        if d["team_id"] not in team_ids:
            bad("deployment names an unknown team")
        deployments.add(d["deployment_id"])
        deps.append({"deployment_id": d["deployment_id"], "team_id": d["team_id"],
                     "criticality": v_criticality(d["criticality"]),
                     "windows": v_windows(d["windows"])})
    return {"teams": teams, "deployments": deps, "feed_token": body["feed_token"],
            "scanner_token": body["scanner_token"], "ops_token": body["ops_token"]}


# --- routes -------------------------------------------------------------------------------------

# (method, pattern, name, callers allowed, needs Idempotency-Key)
ALL = ("feed", "scanner", "team", "ops")
ROUTES = [
    ("POST", r"/tokens", "tokens", ("ops",), True),
    ("POST", r"/releases", "releases", ("feed",), True),
    ("POST", r"/advisories", "advisories", ("feed",), True),
    ("POST", r"/advisories/([^/]+)/exploited", "exploited", ("feed",), True),
    ("GET", r"/advisories/([^/]+)", "get_advisory", ("ops",), False),
    ("POST", r"/deployments/([^/]+)/scans", "scans", ("scanner",), True),
    ("POST", r"/deployments/([^/]+)/changes", "changes", ("ops",), True),
    ("GET", r"/deployments/([^/]+)", "get_deployment", ("team", "ops"), False),
    ("GET", r"/exposures", "get_exposures", ("team", "ops"), False),
    ("GET", r"/summary", "get_summary", ("ops",), False),
    ("POST", r"/plans", "plans", ("ops",), True),
]
ROUTES = [(m, re.compile(p), n, a, k) for m, p, n, a, k in ROUTES]


class Service(exposures.ExposureMixin):
    """All state of the service. Not thread-safe: the caller serialises access."""

    def __init__(self, reset: dict | None = None):
        reset = reset or {"teams": [], "deployments": [], "feed_token": None,
                          "scanner_token": None, "ops_token": None}
        self.reset_body = reset
        self.highest = 0
        self.tokens: dict[str, tuple] = {}
        self.current: dict[str, str] = {}
        self.ever: set[str] = set()
        for role in ROLES:
            if reset[f"{role}_token"] is not None:
                self._grant(reset[f"{role}_token"], role, None)
                self.current[role] = reset[f"{role}_token"]
        self.team_ids = set()
        for t in reset["teams"]:
            self.team_ids.add(t["team_id"])
            self._grant(t["token"], "team", t["team_id"])
            self.current[f"team:{t['team_id']}"] = t["token"]
        self.deployments: dict[str, dict] = {}
        for d in reset["deployments"]:
            self.deployments[d["deployment_id"]] = {
                "deployment_id": d["deployment_id"], "team_id": d["team_id"],
                "criticality": d["criticality"], "windows": list(d["windows"]),
                "packages": {}, "last_scan_day": None}
        self.releases: dict[str, set] = {}
        self.release_list: dict[str, list] = {}      # package -> sorted [(tuple, text)]
        self.advisories: dict[str, dict] = {}
        self.by_package: dict[str, list] = {}
        self.running: dict[str, set] = {}            # package -> deployments running it
        self.plans: dict[int, dict] = {}
        self.idem: dict[tuple, tuple] = {}
        self.log: list[dict] = []                    # recorded requests, for export
        self.sig_cache: dict = {}
        self.forced = None            # upgrades of a journalled plan being replayed
        self.init_exposures()

    def _grant(self, token: str, kind: str, team_id):
        self.tokens[token] = (kind, team_id)
        self.ever.add(token)

    # ---- dispatch ----------------------------------------------------------------------------

    def handle(self, method: str, path: str, query: list, authz, key_header, raw: bytes):
        """Returns (status, body bytes, entry or None). Raises Refusal for refusals that are
        not recorded (everything up to the repeated-key check)."""
        spec, groups = self._match(method, path)
        name, allowed, keyed = spec[2], spec[3], spec[4]
        caller = self._auth(authz)
        if caller[0] not in allowed:
            raise Refusal(403, "forbidden", "not allowed")
        ctx = getattr(self, f"look_{name}")(caller, groups, query) \
            if hasattr(self, f"look_{name}") else None
        if method == "GET":
            data = getattr(self, f"parse_{name}")(ctx, query) \
                if hasattr(self, f"parse_{name}") else None
            status, obj = getattr(self, f"run_{name}")(caller, ctx, data)
            return status, dumps(obj), None
        body = self._json(raw)
        data = getattr(self, f"parse_{name}")(ctx, body)
        key = self._key(key_header) if keyed else None
        ckey = caller[0] if caller[0] != "team" else f"team:{caller[1]}"
        canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
        seen = self.idem.get((ckey, key))
        if seen is not None:
            if seen[0] == path and seen[1] == canon:
                return seen[2], seen[3], None
            raise Refusal(409, "idempotency_key_reuse", "key used for a different request")
        try:
            if data["day"] < self.highest:
                raise Refusal(409, "stale_time", "day is older than the highest accepted day")
            status, obj = getattr(self, f"run_{name}")(caller, ctx, data)
            out = dumps(obj)
        except Refusal as r:
            status, out = r.status, dumps({"error": {"code": r.code, "message": r.message}})
        else:
            if status in (200, 201):
                self.highest = max(self.highest, data["day"])
        self.idem[(ckey, key)] = (path, canon, status, out)
        entry = {"t": authz[7:] if authz else "", "m": method, "p": path, "k": key,
                 "b": body, "s": status}
        if name == "plans" and status == 201:
            entry["u"] = json.loads(out)["plan"]["upgrades"]
        self.log.append(entry)
        return status, out, entry

    def _match(self, method: str, path: str):
        seen_path = False
        for spec in ROUTES:
            m = spec[1].fullmatch(path)
            if m:
                seen_path = True
                if spec[0] == method:
                    return spec, m.groups()
        if seen_path:
            raise Refusal(405, "method_not_allowed", "method not allowed")
        raise Refusal(404, "not_found", "no such path")

    def _auth(self, authz):
        if not authz or not authz.lower().startswith("bearer "):
            raise Refusal(401, "unauthenticated", "missing or unknown token")
        caller = self.tokens.get(authz[7:])
        if caller is None:
            raise Refusal(401, "unauthenticated", "missing or unknown token")
        return caller

    @staticmethod
    def _json(raw: bytes):
        try:
            return json.loads(raw.decode("utf-8"), parse_constant=_no_constant)
        except (ValueError, UnicodeDecodeError, RecursionError):
            bad("body is not valid JSON")

    @staticmethod
    def _key(header):
        if header is None or not 1 <= len(header) <= 200:
            bad("Idempotency-Key must be 1 to 200 characters")
        return header

    # ---- lookups (path ids) --------------------------------------------------------------------

    def look_exploited(self, caller, groups, query):
        return self._advisory(groups[0])

    look_get_advisory = look_exploited

    def _advisory(self, advisory_id):
        a = self.advisories.get(advisory_id)
        if a is None:
            raise Refusal(404, "not_found", "unknown advisory")
        return a

    def look_scans(self, caller, groups, query):
        return self._deployment(groups[0])

    look_changes = look_scans

    def look_get_deployment(self, caller, groups, query):
        d = self._deployment(groups[0])
        if caller[0] == "team" and d["team_id"] != caller[1]:
            raise Refusal(404, "not_found", "unknown deployment")
        return d

    def _deployment(self, deployment_id):
        d = self.deployments.get(deployment_id)
        if d is None:
            raise Refusal(404, "not_found", "unknown deployment")
        return d

    # ---- tokens --------------------------------------------------------------------------------

    def parse_tokens(self, ctx, body):
        if type(body) is not dict:
            bad("body must be an object")
        for k in body:
            if k not in ("token", "day", "role", "team_id"):
                bad(f"unknown field {k!r}")
        for k in ("token", "day"):
            if k not in body:
                bad(f"missing field {k!r}")
        if ("role" in body) == ("team_id" in body):
            bad("name exactly one of role and team_id")
        out = {"token": v_token(body["token"]), "day": v_day(body["day"])}
        if "role" in body:
            if body["role"] not in ("feed", "scanner"):
                bad("role must be feed or scanner")
            out["role"] = body["role"]
        else:
            out["team_id"] = v_id(body["team_id"], "team_id")
        return out

    def run_tokens(self, caller, ctx, data):
        if "team_id" in data and data["team_id"] not in self.team_ids:
            raise Refusal(404, "not_found", "unknown team")
        if data["token"] in self.ever:
            raise Refusal(409, "token_taken", "token is or was held")
        if "role" in data:
            who, key, kind, team = data["role"], data["role"], data["role"], None
            answer = {"role": who, "day": data["day"]}
        else:
            key, kind, team = f"team:{data['team_id']}", "team", data["team_id"]
            answer = {"team_id": team, "day": data["day"]}
        old = self.current.get(key)
        if old is not None:
            self.tokens.pop(old, None)
        self._grant(data["token"], kind, team)
        self.current[key] = data["token"]
        return 200, {"token": answer}

    # ---- releases ------------------------------------------------------------------------------

    def parse_releases(self, ctx, body):
        fields(body, ("package", "version", "day"))
        return {"package": v_package(body["package"]), "version": v_version(body["version"]),
                "day": v_day(body["day"])}

    def run_releases(self, caller, ctx, data):
        pkg, ver = data["package"], data["version"]
        have = self.releases.setdefault(pkg, set())
        if ver in have:
            raise Refusal(409, "already_released", "already released")
        have.add(ver)
        insort(self.release_list.setdefault(pkg, []), (vt(ver), ver))
        return 201, {"release": {"package": pkg, "version": ver, "day": data["day"]}}

    # ---- advisories ----------------------------------------------------------------------------

    def parse_advisories(self, ctx, body):
        fields(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
        sev, lik = body["severity"], body["likelihood"]
        if not is_int(sev) or not 0 <= sev <= 100:
            bad("severity must be an integer from 0 to 100")
        if not is_int(lik) or not 0 <= lik <= 1000:
            bad("likelihood must be an integer from 0 to 1000")
        return {"advisory_id": v_id(body["advisory_id"], "advisory_id"),
                "package": v_package(body["package"]), "ranges": v_ranges(body["ranges"]),
                "severity": sev, "likelihood": lik, "day": v_day(body["day"])}

    def run_advisories(self, caller, ctx, data):
        if data["advisory_id"] in self.advisories:
            raise Refusal(409, "already_exists", "advisory exists")
        adv = {"advisory_id": data["advisory_id"], "package": data["package"],
               "ranges": data["ranges"], "severity": data["severity"],
               "likelihood": data["likelihood"], "published_day": data["day"],
               "exploited_day": None}
        self.advisories[adv["advisory_id"]] = adv
        self.by_package.setdefault(adv["package"], []).append(adv["advisory_id"])
        self.on_advisory(adv, data["day"])
        return 201, {"advisory": self.advisory_view(adv)}

    @staticmethod
    def advisory_view(adv):
        return {"advisory_id": adv["advisory_id"], "package": adv["package"],
                "ranges": adv["ranges"], "severity": adv["severity"],
                "likelihood": adv["likelihood"], "published_day": adv["published_day"],
                "exploited_day": adv["exploited_day"]}

    def parse_exploited(self, ctx, body):
        fields(body, ("day",))
        return {"day": v_day(body["day"])}

    def run_exploited(self, caller, adv, data):
        if adv["exploited_day"] is not None:
            raise Refusal(409, "already_exploited", "already flagged")
        self.set_exploited(adv, data["day"])
        return 200, {"advisory": self.advisory_view(adv)}

    def run_get_advisory(self, caller, adv, data):
        return 200, {"advisory": self.advisory_view(adv)}

    # ---- deployments ---------------------------------------------------------------------------

    @staticmethod
    def deployment_view(d):
        return {"deployment_id": d["deployment_id"], "team_id": d["team_id"],
                "criticality": d["criticality"], "windows": list(d["windows"]),
                "packages": [{"package": p, "version": v}
                             for p, v in sorted(d["packages"].items())],
                "last_scan_day": d["last_scan_day"]}

    def run_get_deployment(self, caller, d, data):
        return 200, {"deployment": self.deployment_view(d)}

    def parse_scans(self, ctx, body):
        fields(body, ("day", "packages"))
        if type(body["packages"]) is not list:
            bad("packages must be a list")
        packages, seen = [], set()
        for p in body["packages"]:
            fields(p, ("package", "version"), what="package entry")
            v_package(p["package"])
            v_version(p["version"])
            if p["package"] in seen:
                bad("package listed twice")
            seen.add(p["package"])
            packages.append((p["package"], p["version"]))
        return {"day": v_day(body["day"]), "packages": packages}

    def run_scans(self, caller, d, data):
        for pkg, ver in data["packages"]:
            if ver not in self.releases.get(pkg, ()):
                raise Refusal(409, "unknown_release", f"{pkg} {ver} is not released")
        for pkg in d["packages"]:
            self.running.get(pkg, set()).discard(d["deployment_id"])
        d["packages"] = dict(data["packages"])
        for pkg in d["packages"]:
            self.running.setdefault(pkg, set()).add(d["deployment_id"])
        d["last_scan_day"] = data["day"]
        self.on_scan(d, data["day"])
        return 200, {"deployment": self.deployment_view(d)}

    def parse_changes(self, ctx, body):
        fields(body, ("day",), ("criticality", "windows"))
        if "criticality" not in body and "windows" not in body:
            bad("a change needs criticality or windows")
        out = {"day": v_day(body["day"])}
        if "criticality" in body:
            out["criticality"] = v_criticality(body["criticality"])
        if "windows" in body:
            out["windows"] = v_windows(body["windows"])
        return out

    def run_changes(self, caller, d, data):
        if "criticality" in data:
            self.set_criticality(d, data["criticality"])
        if "windows" in data:
            d["windows"] = data["windows"]
        return 200, {"deployment": self.deployment_view(d)}

    # ---- plans ---------------------------------------------------------------------------------

    def parse_plans(self, ctx, body):
        fields(body, ("day", "slots"))
        slots = body["slots"]
        if not is_int(slots) or not 0 <= slots <= 1000:
            bad("slots must be an integer from 0 to 1000")
        return {"day": v_day(body["day"]), "slots": slots}

    def run_plans(self, caller, ctx, data):
        day = data["day"]
        if day in self.plans:
            raise Refusal(409, "already_planned", "a plan exists for that day")
        upgrades = self.forced if self.forced is not None \
            else planner.make_plan(self, day, data["slots"])
        plan = {"day": day, "slots": data["slots"], "upgrades": upgrades}
        self.plans[day] = plan
        return 201, {"plan": plan}

    # ---- state transfer ------------------------------------------------------------------------

    def export(self) -> dict:
        return {"format": "exposure-journal", "version": 1, "reset": self.reset_body,
                "requests": self.log}


def _no_constant(name):
    raise ValueError(name)


def rebuild(doc) -> "Service":
    """A service restored from an export document; raises ValueError on anything the service
    did not produce."""
    if type(doc) is not dict or set(doc) != {"format", "version", "reset", "requests"} \
            or doc["format"] != "exposure-journal" or doc["version"] != 1 \
            or type(doc["requests"]) is not list:
        raise ValueError("not an export")
    try:
        reset = parse_reset(doc["reset"])
    except Refusal as r:
        raise ValueError(r.message) from None
    svc = Service(reset)
    for e in doc["requests"]:
        if type(e) is not dict or not {"t", "m", "p", "k", "b", "s"} <= set(e) <= \
                {"t", "m", "p", "k", "b", "s", "u"} \
                or type(e["t"]) is not str or e["m"] != "POST" or type(e["p"]) is not str \
                or type(e["k"]) is not str or not is_int(e["s"]):
            raise ValueError("bad request entry")
        svc.forced = e.get("u")
        try:
            status, _, entry = svc.handle("POST", e["p"], [], "Bearer " + e["t"], e["k"],
                                          json.dumps(e["b"]).encode("utf-8"))
        except Refusal:
            raise ValueError("entry does not replay") from None
        finally:
            svc.forced = None
        if entry is None or status != e["s"]:
            raise ValueError("entry does not replay")
    return svc
