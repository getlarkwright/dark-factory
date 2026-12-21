"""Exposure service: state, validation and request handling (no HTTP, no disk)."""
from __future__ import annotations

import json
import re
from bisect import bisect_right, insort

import exposures
import planner
import versions

ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ROLES = ("feed", "scanner", "ops")
ECOSYSTEMS = versions.ECOSYSTEMS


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


def v_ecosystem(body):
    eco = body.get("ecosystem", "plain")
    if type(eco) is not str or eco not in ECOSYSTEMS:
        bad("unknown ecosystem")
    return eco


def v_version(eco, x):
    k = versions.key(eco, x)
    if k is None:
        bad("not a version")
    return k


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


def v_ranges(eco, x):
    """Ranges as published, and the same with bounds as comparable keys."""
    if type(x) is not list or not 1 <= len(x) <= 10:
        bad("ranges must hold 1 to 10 ranges")
    out, keyed = [], []
    for r in x:
        fields(r, ("introduced", "fixed"), what="range")
        lo, hi = r["introduced"], r["fixed"]
        klo = v_version(eco, lo) if lo is not None else None
        khi = v_version(eco, hi) if hi is not None else None
        if klo is not None and khi is not None and not klo < khi:
            bad("introduced must be older than fixed")
        out.append({"introduced": lo, "fixed": hi})
        keyed.append((klo, khi))
    return out, keyed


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
ROUTES = [
    ("POST", r"/tokens", "tokens", ("ops",), True),
    ("POST", r"/releases", "releases", ("feed",), True),
    ("POST", r"/yanks", "yanks", ("feed",), True),
    ("POST", r"/advisories", "advisories", ("feed",), True),
    ("POST", r"/advisories/([^/]+)/exploited", "exploited", ("feed",), True),
    ("GET", r"/advisories/([^/]+)", "get_advisory", ("ops",), False),
    ("POST", r"/deployments/([^/]+)/scans", "scans", ("scanner",), True),
    ("POST", r"/deployments/([^/]+)/changes", "changes", ("ops",), True),
    ("GET", r"/deployments/([^/]+)", "get_deployment", ("team", "ops"), False),
    ("POST", r"/freezes", "freezes", ("team", "ops"), True),
    ("GET", r"/exposures", "get_exposures", ("team", "ops"), False),
    ("GET", r"/summary", "get_summary", ("ops",), False),
    ("POST", r"/plans", "plans", ("ops",), True),
]
ROUTES = [(m, re.compile(p), n, a, k) for m, p, n, a, k in ROUTES]


def _no_constant(name):
    raise ValueError(name)


class Service(exposures.ExposureMixin):
    """All state of the service. Not thread-safe: the caller serialises access."""

    def __init__(self, reset: dict | None = None):
        reset = reset or {"teams": [], "deployments": [], "feed_token": None,
                          "scanner_token": None, "ops_token": None}
        self.reset_body = reset
        self.highest = 0
        self.legacy = 0               # 1: stage-1 shaped responses, 2: stage-2 shaped (imports)
        self.min_asof = 0             # earliest day the past can be read after an import
        self.rel_req: dict[tuple, list] = {}         # (pk, version key) -> [(dep pk, (lo, hi))]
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
                "packages": {}, "pkeys": {}, "last_scan_day": None, "via": {},
                "sh_days": [-1], "sh": [(d["criticality"], tuple(d["windows"]))],
                "ph_days": [], "ph": []}
        self.releases: dict[tuple, dict] = {}        # pk -> {version key: text as released}
        self.release_list: dict[tuple, list] = {}    # pk -> sorted [(key, text)]
        self.yanked: dict[tuple, set] = {}           # pk -> {version keys}
        self.pkg_rev: dict[tuple, int] = {}          # pk -> changes to its releases/advisories
        self.advisories: dict[str, dict] = {}
        self.by_package: dict[tuple, list] = {}      # pk -> [advisory ids]
        self.running: dict[tuple, set] = {}          # pk -> deployments running it
        self.freezes: dict[str, list] = {}           # deployment -> [(from, until)]
        self.plans: dict[int, dict] = {}
        self.idem: dict[tuple, tuple] = {}
        self.log: list[dict] = []                    # recorded requests, for export
        self.sig_cache: dict = {}
        self.forced = None            # upgrades of a journalled plan being replayed
        self.init_exposures()

    def _grant(self, token: str, kind: str, team_id):
        self.tokens[token] = (kind, team_id)
        self.ever.add(token)

    def _rev(self, pk):
        self.pkg_rev[pk] = self.pkg_rev.get(pk, 0) + 1

    def pkg(self, pk, **rest) -> dict:
        """A record naming a package: ecosystem beside the package name."""
        out = {} if self.legacy == 1 else {"ecosystem": pk[0]}
        out["package"] = pk[1]
        out.update(rest)
        return out

    # ---- dispatch ----------------------------------------------------------------------------

    def handle(self, method: str, path: str, query: list, authz, key_header, raw: bytes,
               fixed: bytes | None = None):
        """Returns (status, body bytes, entry or None). Raises Refusal for refusals that are
        not recorded (everything up to the repeated-key check). `fixed` is the response a
        journalled request had when it was first answered."""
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
        upgrades = None
        try:
            if data["day"] < self.highest:
                raise Refusal(409, "stale_time", "day is older than the highest accepted day")
            status, obj = getattr(self, f"run_{name}")(caller, ctx, data)
            out = dumps(obj)
            if name == "plans":
                upgrades = obj["plan"]["upgrades"]
        except Refusal as r:
            status, out = r.status, dumps({"error": {"code": r.code, "message": r.message}})
        else:
            if status in (200, 201):
                self.highest = max(self.highest, data["day"])
        if fixed is not None:
            out = fixed
        self.idem[(ckey, key)] = (path, canon, status, out)
        entry = {"t": authz[7:] if authz else "", "m": method, "p": path, "k": key,
                 "b": body, "s": status, "r": out.decode("utf-8")}
        if upgrades is not None:
            entry["u"] = upgrades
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

    # ---- releases and yanks ----------------------------------------------------------------------

    def parse_releases(self, ctx, body):
        fields(body, ("package", "version", "day"), ("ecosystem", "requires"))
        eco = v_ecosystem(body)
        name = v_package(body["package"])
        key = v_version(eco, body["version"])
        out = {"pk": (eco, name), "version": body["version"], "vkey": key,
               "day": v_day(body["day"]), "requires": [], "req": []}
        if "requires" in body:
            reqs = body["requires"]
            if type(reqs) is not list or len(reqs) > 10:
                bad("requires must be a list of up to 10 requirements")
            seen = set()
            for r in reqs:
                fields(r, ("package", "range"), what="requirement")
                dep = v_package(r["package"])
                if dep == name:
                    bad("a release cannot require its own package")
                if dep in seen:
                    bad("a package is required at most once")
                seen.add(dep)
                ranges, keyed = v_ranges(eco, [r["range"]])
                out["requires"].append({"package": dep, "range": ranges[0]})
                out["req"].append(((eco, dep), keyed[0]))
        return out

    def run_releases(self, caller, ctx, data):
        pk, ver, vkey = data["pk"], data["version"], data["vkey"]
        have = self.releases.setdefault(pk, {})
        if vkey in have:
            raise Refusal(409, "already_released", "already released")
        have[vkey] = ver
        insort(self.release_list.setdefault(pk, []), (vkey, ver))
        self.rel_req[(pk, vkey)] = data["req"]
        self._rev(pk)
        for dep, _ in data["req"]:
            self._rev(dep)
        extra = {"requires": data["requires"]} if not self.legacy else {}
        return 201, {"release": self.pkg(pk, version=ver, day=data["day"], **extra)}

    def parse_yanks(self, ctx, body):
        fields(body, ("package", "version", "day"), ("ecosystem",))
        eco = v_ecosystem(body)
        name = v_package(body["package"])
        key = v_version(eco, body["version"])
        return {"pk": (eco, name), "version": body["version"], "vkey": key,
                "day": v_day(body["day"])}

    def run_yanks(self, caller, ctx, data):
        pk, vkey = data["pk"], data["vkey"]
        text = self.releases.get(pk, {}).get(vkey)
        if text is None:
            raise Refusal(409, "unknown_release", "not released")
        gone = self.yanked.setdefault(pk, set())
        if vkey in gone:
            raise Refusal(409, "already_yanked", "already yanked")
        gone.add(vkey)
        self._rev(pk)
        return 200, {"yank": self.pkg(pk, version=text, day=data["day"])}

    # ---- advisories ----------------------------------------------------------------------------

    def parse_advisories(self, ctx, body):
        fields(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
               ("ecosystem",))
        eco = v_ecosystem(body)
        sev, lik = body["severity"], body["likelihood"]
        if not is_int(sev) or not 0 <= sev <= 100:
            bad("severity must be an integer from 0 to 100")
        if not is_int(lik) or not 0 <= lik <= 1000:
            bad("likelihood must be an integer from 0 to 1000")
        ranges, keyed = v_ranges(eco, body["ranges"])
        return {"advisory_id": v_id(body["advisory_id"], "advisory_id"),
                "pk": (eco, v_package(body["package"])), "ranges": ranges, "rt": keyed,
                "severity": sev, "likelihood": lik, "day": v_day(body["day"])}

    def run_advisories(self, caller, ctx, data):
        if data["advisory_id"] in self.advisories:
            raise Refusal(409, "already_exists", "advisory exists")
        adv = {"advisory_id": data["advisory_id"], "pk": data["pk"],
               "ranges": data["ranges"], "_rt": data["rt"], "severity": data["severity"],
               "likelihood": data["likelihood"], "published_day": data["day"],
               "exploited_day": None}
        self.advisories[adv["advisory_id"]] = adv
        self.by_package.setdefault(adv["pk"], []).append(adv["advisory_id"])
        self._rev(adv["pk"])
        self.on_advisory(adv, data["day"])
        return 201, {"advisory": self.advisory_view(adv)}

    def advisory_view(self, adv):
        out = {"advisory_id": adv["advisory_id"]}
        out.update(self.pkg(adv["pk"], ranges=adv["ranges"], severity=adv["severity"],
                            likelihood=adv["likelihood"], published_day=adv["published_day"],
                            exploited_day=adv["exploited_day"]))
        return out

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

    def deployment_view(self, d, as_of=None):
        if as_of is None:
            crit, windows, packages, last = d["criticality"], d["windows"], d["packages"], \
                d["last_scan_day"]
        else:
            crit, windows = self.settings_at(d, as_of)
            i = bisect_right(d["ph_days"], as_of) - 1
            packages, last = (d["ph"][i], d["ph_days"][i]) if i >= 0 else ({}, None)
        return {"deployment_id": d["deployment_id"], "team_id": d["team_id"],
                "criticality": crit, "windows": list(windows),
                "packages": [self.pkg(pk, version=packages[pk]) for pk in sorted(packages)],
                "last_scan_day": last}

    @staticmethod
    def settings_at(d, day):
        i = bisect_right(d["sh_days"], day) - 1
        return d["sh"][i]

    def v_asof(self, query):
        val = None
        for k, v in query:
            if k == "as_of":
                val = v
                break
        if val is None:
            return None
        if not re.fullmatch(r"[0-9]{1,9}", val):
            bad("as_of must be a day")
        x = int(val)
        if x > self.highest or x < self.min_asof:
            bad("as_of must be a day from the earliest readable day to the highest accepted day")
        return x

    def parse_get_deployment(self, ctx, query):
        return self.v_asof(query)

    def run_get_deployment(self, caller, d, data):
        return 200, {"deployment": self.deployment_view(d, data)}

    def parse_scans(self, ctx, body):
        fields(body, ("day", "packages"))
        if type(body["packages"]) is not list:
            bad("packages must be a list")
        packages, seen = [], set()
        for p in body["packages"]:
            fields(p, ("package", "version"), ("ecosystem",), what="package entry")
            eco = v_ecosystem(p)
            pk = (eco, v_package(p["package"]))
            vkey = v_version(eco, p["version"])
            if pk in seen:
                bad("package listed twice")
            seen.add(pk)
            packages.append((pk, p["version"], vkey))
        return {"day": v_day(body["day"]), "packages": packages}

    def run_scans(self, caller, d, data):
        for pk, text, vkey in data["packages"]:
            if vkey not in self.releases.get(pk, ()):
                raise Refusal(409, "unknown_release", f"{pk[1]} {text} is not released")
        for pk in d["packages"]:
            self.running.get(pk, set()).discard(d["deployment_id"])
        d["packages"] = {pk: text for pk, text, _ in data["packages"]}
        d["pkeys"] = {pk: vkey for pk, _, vkey in data["packages"]}
        for pk in d["packages"]:
            self.running.setdefault(pk, set()).add(d["deployment_id"])
        d["last_scan_day"] = data["day"]
        d["ph_days"].append(data["day"])
        d["ph"].append(dict(d["packages"]))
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
        d["sh_days"].append(data["day"])
        d["sh"].append((d["criticality"], tuple(d["windows"])))
        return 200, {"deployment": self.deployment_view(d)}

    # ---- freezes -------------------------------------------------------------------------------

    def parse_freezes(self, ctx, body):
        fields(body, ("deployment_id", "from", "until", "day"))
        day = v_day(body["day"])
        start, until = body["from"], body["until"]
        if not is_int(start) or start < day:
            bad("from must be a day, at least day")
        if not is_int(until) or until < start:
            bad("until must be a day, at least from")
        return {"deployment_id": v_id(body["deployment_id"], "deployment_id"),
                "from": start, "until": until, "day": day}

    def run_freezes(self, caller, ctx, data):
        d = self.deployments.get(data["deployment_id"])
        if d is None or (caller[0] == "team" and d["team_id"] != caller[1]):
            raise Refusal(404, "not_found", "unknown deployment")
        self.freezes.setdefault(d["deployment_id"], []).append((data["from"], data["until"]))
        return 201, {"freeze": {"deployment_id": d["deployment_id"], "from": data["from"],
                                "until": data["until"], "day": data["day"]}}

    def frozen(self, deployment_id: str, day: int) -> bool:
        return any(a <= day <= b for a, b in self.freezes.get(deployment_id, ()))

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
            else planner.make_plan(self, day, data["slots"], self.legacy)
        plan = {"day": day, "slots": data["slots"], "upgrades": upgrades}
        self.plans[day] = plan
        return 201, {"plan": plan}

    # ---- state transfer ------------------------------------------------------------------------

    def export(self) -> dict:
        return {"format": "exposure-journal", "version": 3, "reset": self.reset_body,
                "min_asof": self.min_asof, "requests": self.log}


def rebuild(doc) -> "Service":
    """A service restored from an export document (this service's, or an earlier stage's);
    raises ValueError on anything the service did not produce."""
    if type(doc) is not dict or doc.get("format") != "exposure-journal" \
            or doc.get("version") not in (1, 2, 3) or type(doc.get("requests")) is not list:
        raise ValueError("not an export")
    version = doc["version"]
    if set(doc) != ({"format", "version", "reset", "requests"} | ({"min_asof"} if version == 3
                                                                   else set())):
        raise ValueError("not an export")
    try:
        reset = parse_reset(doc["reset"])
    except Refusal as r:
        raise ValueError(r.message) from None
    svc = Service(reset)
    legacy = version < 3
    svc.legacy = 1 if version == 1 else 2 if version == 2 else 0
    if version == 3 and (not is_int(doc["min_asof"]) or doc["min_asof"] < 0):
        raise ValueError("bad min_asof")
    first_hand = version == 1          # stage-1 documents carry no first responses
    allowed = {"t", "m", "p", "k", "b", "s", "u"} | (set() if first_hand else {"r"})
    need = {"t", "m", "p", "k", "b", "s"} | (set() if first_hand else {"r"})
    for e in doc["requests"]:
        if type(e) is not dict or not need <= set(e) <= allowed \
                or type(e["t"]) is not str or e["m"] != "POST" or type(e["p"]) is not str \
                or type(e["k"]) is not str or not is_int(e["s"]) \
                or (not first_hand and type(e["r"]) is not str):
            raise ValueError("bad request entry")
        svc.forced = e.get("u")
        try:
            status, _, entry = svc.handle(
                "POST", e["p"], [], "Bearer " + e["t"], e["k"],
                json.dumps(e["b"]).encode("utf-8"),
                None if first_hand else e["r"].encode("utf-8"))
        except Refusal:
            raise ValueError("entry does not replay") from None
        finally:
            svc.forced = None
        if entry is None or status != e["s"]:
            raise ValueError("entry does not replay")
    svc.legacy = 0
    svc.min_asof = doc["min_asof"] if version == 3 else svc.highest
    return svc
