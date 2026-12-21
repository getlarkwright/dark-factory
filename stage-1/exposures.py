"""Exposures (§9) and the summary (§11): which deployments are exposed to which advisories."""
from __future__ import annotations

import re

from bisect import bisect_right

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def fix_by_for(opened_day: int, severity: int) -> int:
    return opened_day + next(days for floor, days in BANDS if severity >= floor)


def ranges_inside(core_vt, ranges, version: str) -> bool:
    """Whether `version` lies inside any of the advisory's ranges."""
    at = core_vt(version)
    for r in ranges:
        lo, hi = r["introduced"], r["fixed"]
        if (lo is None or at >= core_vt(lo)) and (hi is None or at < core_vt(hi)):
            return True
    return False


class ExposureMixin:
    def init_exposures(self):
        self.exposures: dict[tuple, dict] = {}     # (deployment_id, advisory_id) -> exposure
        self.dep_exp: dict[str, dict] = {}         # deployment_id -> {advisory_id: exposure}

    # ---- the rule: exposed exactly while the deployment runs a version inside a range ------

    def inside(self, adv: dict, version: str) -> bool:
        from core import vt  # pylint: disable=import-outside-toplevel
        return ranges_inside(vt, adv["ranges"], version)

    def _open(self, dep_id: str, adv: dict, version: str, day: int):
        e = {"deployment_id": dep_id, "advisory_id": adv["advisory_id"],
             "package": adv["package"], "version": version, "opened_day": day,
             "fix_by": fix_by_for(day, adv["severity"])}
        self.exposures[(dep_id, adv["advisory_id"])] = e
        self.dep_exp.setdefault(dep_id, {})[adv["advisory_id"]] = e

    def on_advisory(self, adv: dict, day: int):
        for dep_id in self.running.get(adv["package"], ()):
            version = self.deployments[dep_id]["packages"][adv["package"]]
            if self.inside(adv, version):
                self._open(dep_id, adv, version, day)

    def on_scan(self, d: dict, day: int):
        dep_id = d["deployment_id"]
        holding = {}
        for pkg, ver in d["packages"].items():
            for aid in self.by_package.get(pkg, ()):
                if self.inside(self.advisories[aid], ver):
                    holding[aid] = (pkg, ver)
        have = self.dep_exp.get(dep_id, {})
        for aid in [a for a in have if a not in holding]:
            del have[aid]
            del self.exposures[(dep_id, aid)]
        for aid, (pkg, ver) in holding.items():
            if aid in have:
                have[aid]["version"] = ver
            else:
                self._open(dep_id, self.advisories[aid], ver, day)

    # ---- weights ---------------------------------------------------------------------------

    def weight(self, e: dict, day: int) -> int:
        adv = self.advisories[e["advisory_id"]]
        w = self.deployments[e["deployment_id"]]["criticality"] * adv["severity"]
        if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
            w *= 10
        if day > e["fix_by"]:
            w *= 5
        return w

    def exposure_view(self, e: dict) -> dict:
        return {"deployment_id": e["deployment_id"], "advisory_id": e["advisory_id"],
                "package": e["package"], "version": e["version"],
                "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                "exploited": self.advisories[e["advisory_id"]]["exploited_day"] is not None,
                "overdue": self.highest > e["fix_by"]}

    # ---- GET /exposures --------------------------------------------------------------------

    def look_get_exposures(self, caller, groups, query):
        from core import Refusal  # pylint: disable=import-outside-toplevel
        wanted = None
        for k, v in query:
            if k == "deployment_id":
                wanted = v
                break
        if wanted is not None:
            d = self.deployments.get(wanted)
            if d is None or (caller[0] == "team" and d["team_id"] != caller[1]):
                raise Refusal(404, "not_found", "unknown deployment")
        return wanted

    def parse_get_exposures(self, ctx, query):
        from core import bad  # pylint: disable=import-outside-toplevel
        limit, after = 100, None
        seen = set()
        for k, v in query:
            if k in seen:
                continue
            seen.add(k)
            if k == "limit":
                if not re.fullmatch(r"[0-9]{1,9}", v) or not 1 <= int(v) <= 500:
                    bad("limit must be an integer from 1 to 500")
                limit = int(v)
            elif k == "after":
                parts = v.split("/")
                if len(parts) != 2 or not all(ID_RE.fullmatch(p) for p in parts):
                    bad("after must be <deployment_id>/<advisory_id>")
                after = (parts[0], parts[1])
        return {"deployment": ctx, "limit": limit, "after": after}

    def run_get_exposures(self, caller, ctx, data):
        if data["deployment"] is not None:
            keys = sorted(self.dep_exp.get(data["deployment"], {}).values(),
                          key=lambda e: e["advisory_id"])
            keys = [(e["deployment_id"], e["advisory_id"]) for e in keys]
        else:
            keys = sorted(self.exposures)
            if caller[0] == "team":
                keys = [k for k in keys if self.deployments[k[0]]["team_id"] == caller[1]]
        if data["after"] is not None:
            keys = keys[bisect_right(keys, data["after"]):]
        limit = data["limit"]
        page = keys[:limit]
        return 200, {"exposures": [self.exposure_view(self.exposures[k]) for k in page],
                     "has_more": len(keys) > limit}

    # ---- GET /summary ----------------------------------------------------------------------

    def run_get_summary(self, caller, ctx, data):
        day = self.highest
        overdue = exploited = risk = 0
        for e in self.exposures.values():
            adv = self.advisories[e["advisory_id"]]
            if day > e["fix_by"]:
                overdue += 1
            if adv["exploited_day"] is not None:
                exploited += 1
            risk += self.weight(e, day)
        return 200, {"day": day, "open_exposures": len(self.exposures), "overdue": overdue,
                     "exploited_open": exploited, "risk": risk}
