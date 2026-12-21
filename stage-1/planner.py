"""Daily patch planner.

Rules 3 and 4 of the requirements are structural: only (deployment, package) pairs of
deployments whose windows include the day, only packages they run, only to a released
version that is newer and that closes at least one open exposure of that pair; at most one
per pair; the list is filled up to `slots` whenever such pairs remain.

Choice within those rules (ranking):
  * Each candidate pair gets a target version: the released newer version that closes the most
    expected loss across *all* open exposures of that pair (not just one advisory), minus the
    loss of any exposure the target would open; ties go to the newest version.
  * Candidates are ranked by the expected loss avoided by acting now instead of at the
    deployment's next window (the loss accrued until then, on the weight formula, with the
    exploit chance of unflagged advisories and the overdue step taken into account).
"""
from __future__ import annotations

import math

LOOKAHEAD = 5        # days of loss counted at least, whatever the next window is
EXPLOIT_MEAN = 10.0  # mean days from publication to exploitation of an exploited advisory
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def _ranges_t(svc, adv):
    cached = adv.get("_rt")
    if cached is None:
        from core import vt  # pylint: disable=import-outside-toplevel
        cached = [(vt(r["introduced"]) if r["introduced"] else None,
                   vt(r["fixed"]) if r["fixed"] else None) for r in adv["ranges"]]
        adv["_rt"] = cached
    return cached


def inside_t(svc, adv, t) -> bool:
    for lo, hi in _ranges_t(svc, adv):
        if (lo is None or t >= lo) and (hi is None or t < hi):
            return True
    return False


def _p_exploited_by(adv, day: int, t: int) -> float:
    """Chance an advisory not exploited by `day` is exploited by day `t` (a model of the
    feed: `likelihood` per mille ever, about ten days after publication)."""
    p = adv["likelihood"] / 1000.0
    pub = adv["published_day"]

    def cdf(x):
        k = x - pub - 1
        return p * (1 - math.exp(-(k + 1) / EXPLOIT_MEAN)) if k >= 0 else 0.0
    base = cdf(day)
    left = 1 - base
    if left <= 1e-9:
        return 0.0
    return max(0.0, min(1.0, (cdf(t) - base) / left))


def _loss(adv, crit: int, fix_by: int, day: int, horizon: int) -> float:
    """Expected weight summed over days day .. day+horizon-1."""
    total = 0.0
    flagged = adv["exploited_day"] is not None
    for t in range(day, day + horizon):
        if flagged and adv["exploited_day"] <= t:
            x = 10.0
        elif flagged:
            x = 1.0
        else:
            x = 1.0 + 9.0 * _p_exploited_by(adv, day, t)
        total += crit * adv["severity"] * x * (5 if t > fix_by else 1)
    return total


def _gap(windows, day: int) -> int:
    """Days from `day` to the deployment's next window after it (1..7)."""
    for k in range(1, 8):
        if (day + k) % 7 in windows:
            return k
    return 7


def make_plan(svc, day: int, slots: int) -> list:
    if slots <= 0:
        return []
    groups: dict[tuple, list] = {}
    for (dep_id, _adv_id), e in svc.exposures.items():
        if day % 7 in svc.deployments[dep_id]["windows"]:
            groups.setdefault((dep_id, e["package"]), []).append(e)
    from core import vt  # pylint: disable=import-outside-toplevel
    ranked = []
    for (dep_id, pkg), exps in groups.items():
        dep = svc.deployments[dep_id]
        crit = dep["criticality"]
        horizon = max(_gap(dep["windows"], day), LOOKAHEAD)
        running = vt(exps[0]["version"])
        newer = [(t, v) for t, v in svc.release_list.get(pkg, ()) if t > running]
        if not newer:
            continue
        gains = []
        for e in exps:
            adv = svc.advisories[e["advisory_id"]]
            gains.append((adv, _loss(adv, crit, e["fix_by"], day, horizon)))
        others = []
        for aid in svc.by_package.get(pkg, ()):
            adv = svc.advisories[aid]
            if not inside_t(svc, adv, running):
                others.append((adv, _loss(adv, crit, day + next(
                    d for f, d in BANDS if adv["severity"] >= f), day, horizon)))
        best = None
        for t, v in newer:
            net, closes = 0.0, False
            for adv, g in gains:
                if not inside_t(svc, adv, t):
                    net += g
                    closes = True
            if not closes:
                continue
            for adv, g in others:
                if inside_t(svc, adv, t):
                    net -= g
            if best is None or (net, t) > (best[0], best[1]):
                best = (net, t, v)
        if best is not None:
            ranked.append((-best[0], dep_id, pkg, best[2]))
    ranked.sort()
    return [{"deployment_id": d, "package": p, "version": v} for _, d, p, v in ranked[:slots]]
