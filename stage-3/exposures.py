"""Exposures (§9) and the summary (§11): which deployments are exposed to which advisories.

Everything a read needs is kept incrementally: sorted key lists (global and per team) for the
listing, and per-fix-by-day aggregates for the summary, so no read is O(open exposures)."""
from __future__ import annotations

import re

from bisect import bisect_left, bisect_right, insort

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def fix_by_for(opened_day: int, severity: int) -> int:
    return opened_day + next(days for floor, days in BANDS if severity >= floor)


class ExposureMixin:
    def init_exposures(self):
        self.exposures: dict[tuple, dict] = {}     # (deployment_id, advisory_id) -> exposure
        self.dep_exp: dict[str, dict] = {}         # deployment_id -> {advisory_id: exposure}
        self.adv_exp: dict[str, set] = {}          # advisory_id -> {deployment_id}
        self.keys: list[tuple] = []                # all keys, sorted
        self.team_keys: dict[str, list] = {}       # team_id -> sorted keys
        self.eco_keys: dict[str, list] = {}        # ecosystem -> sorted keys
        self.fixagg: dict[int, list] = {}          # fix_by -> [count, exploited, base weight]

    # ---- aggregates ------------------------------------------------------------------------

    def _add(self, e: dict, sign: int):
        adv = self.advisories[e["advisory_id"]]
        flagged = adv["exploited_day"] is not None
        agg = self.fixagg.get(e["fix_by"])
        if agg is None:
            agg = self.fixagg[e["fix_by"]] = [0, 0, 0]
        agg[0] += sign
        if flagged:
            agg[1] += sign
        agg[2] += sign * self.deployments[e["deployment_id"]]["criticality"] \
            * adv["severity"] * (10 if flagged else 1)
        if agg[0] == 0:
            del self.fixagg[e["fix_by"]]

    def set_exploited(self, adv: dict, day: int):
        exps = [self.exposures[(d, adv["advisory_id"])]
                for d in self.adv_exp.get(adv["advisory_id"], ())]
        for e in exps:
            self._add(e, -1)
        adv["exploited_day"] = day
        for e in exps:
            self._add(e, 1)

    def set_criticality(self, d: dict, criticality: int):
        exps = list(self.dep_exp.get(d["deployment_id"], {}).values())
        for e in exps:
            self._add(e, -1)
        d["criticality"] = criticality
        for e in exps:
            self._add(e, 1)

    # ---- the rule: exposed exactly while the deployment runs a version inside a range ------

    @staticmethod
    def inside(adv: dict, vkey) -> bool:
        for lo, hi in adv["_rt"]:
            if (lo is None or vkey >= lo) and (hi is None or vkey < hi):
                return True
        return False

    def _open(self, dep_id: str, adv: dict, text: str, day: int):
        aid = adv["advisory_id"]
        e = {"deployment_id": dep_id, "advisory_id": aid, "pk": adv["pk"],
             "version": text, "opened_day": day,
             "fix_by": fix_by_for(day, adv["severity"])}
        key = (dep_id, aid)
        self.exposures[key] = e
        self.dep_exp.setdefault(dep_id, {})[aid] = e
        self.adv_exp.setdefault(aid, set()).add(dep_id)
        insort(self.keys, key)
        insort(self.team_keys.setdefault(self.deployments[dep_id]["team_id"], []), key)
        insort(self.eco_keys.setdefault(adv["pk"][0], []), key)
        self._add(e, 1)

    def _close(self, dep_id: str, aid: str):
        key = (dep_id, aid)
        e = self.exposures.pop(key)
        self._add(e, -1)
        del self.dep_exp[dep_id][aid]
        self.adv_exp[aid].discard(dep_id)
        del self.keys[bisect_left(self.keys, key)]
        tk = self.team_keys[self.deployments[dep_id]["team_id"]]
        del tk[bisect_left(tk, key)]
        ek = self.eco_keys[e["pk"][0]]
        del ek[bisect_left(ek, key)]

    def on_advisory(self, adv: dict, day: int):
        pk = adv["pk"]
        for dep_id in self.running.get(pk, ()):
            d = self.deployments[dep_id]
            if self.inside(adv, d["pkeys"][pk]):
                self._open(dep_id, adv, d["packages"][pk], day)

    def on_scan(self, d: dict, day: int):
        dep_id = d["deployment_id"]
        holding = {}
        for pk, vkey in d["pkeys"].items():
            for aid in self.by_package.get(pk, ()):
                if self.inside(self.advisories[aid], vkey):
                    holding[aid] = d["packages"][pk]
        have = self.dep_exp.get(dep_id, {})
        for aid in [a for a in have if a not in holding]:
            self._close(dep_id, aid)
        for aid, text in holding.items():
            if aid in have:
                have[aid]["version"] = text
            else:
                self._open(dep_id, self.advisories[aid], text, day)

    # ---- views -----------------------------------------------------------------------------

    def exposure_view(self, e: dict) -> dict:
        return {"deployment_id": e["deployment_id"], "advisory_id": e["advisory_id"],
                "ecosystem": e["pk"][0], "package": e["pk"][1], "version": e["version"],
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
        limit, after, eco = 100, None, None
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
            elif k == "ecosystem":
                if v not in ("plain", "wren", "heron", "crane"):
                    bad("unknown ecosystem")
                eco = v
        return {"deployment": ctx, "limit": limit, "after": after, "eco": eco}

    def run_get_exposures(self, caller, ctx, data):
        limit, after, eco = data["limit"], data["after"], data["eco"]
        if data["deployment"] is not None:
            dep = data["deployment"]
            es = self.dep_exp.get(dep, {})
            aids = sorted(a for a, e in es.items() if eco is None or e["pk"][0] == eco)
            if after is not None:
                aids = [a for a in aids if (dep, a) > after]
            page = [(dep, a) for a in aids[:limit]]
            more = len(aids) > limit
        else:
            if caller[0] == "team":
                keys, team = self.team_keys.get(caller[1], []), True
            elif eco is not None:
                keys, team = self.eco_keys.get(eco, []), False
            else:
                keys, team = self.keys, False
            start = bisect_right(keys, after) if after is not None else 0
            if team and eco is not None:
                page, more, i = [], False, start
                while i < len(keys):
                    k = keys[i]
                    i += 1
                    if self.exposures[k]["pk"][0] != eco:
                        continue
                    if len(page) == limit:
                        more = True
                        break
                    page.append(k)
            else:
                page = keys[start:start + limit]
                more = len(keys) > start + limit
        return 200, {"exposures": [self.exposure_view(self.exposures[k]) for k in page],
                     "has_more": more}

    # ---- GET /summary ----------------------------------------------------------------------

    def run_get_summary(self, caller, ctx, data):
        day = self.highest
        count = overdue = exploited = risk = 0
        for fix_by, (c, x, base) in self.fixagg.items():
            count += c
            exploited += x
            if day > fix_by:
                overdue += c
                risk += 5 * base
            else:
                risk += base
        return 200, {"day": day, "open_exposures": count, "overdue": overdue,
                     "exploited_open": exploited, "risk": risk}
