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

Speed: which versions close which advisories depends only on (package, running version, the
advisories exposed, the releases and advisories of the package), so it is cached and shared by
every deployment in the same position; losses use per-advisory prefix sums.
"""
from __future__ import annotations

import math

LOOKAHEAD = 5        # days of loss counted at least, whatever the next window is
EXPLOIT_MEAN = 10.0  # mean days from publication to exploitation of an exploited advisory
CACHE_LIMIT = 200000


def _ranges_t(adv):
    cached = adv.get("_rt")
    if cached is None:
        from core import vt  # pylint: disable=import-outside-toplevel
        cached = [(vt(r["introduced"]) if r["introduced"] else None,
                   vt(r["fixed"]) if r["fixed"] else None) for r in adv["ranges"]]
        adv["_rt"] = cached
    return cached


def inside_t(adv, t) -> bool:
    for lo, hi in _ranges_t(adv):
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


def _prefix(adv, day: int, horizon: int) -> list:
    """S[k] = sum of the exploit factor over days day .. day+k-1."""
    out = [0.0]
    flagged = adv["exploited_day"] is not None
    for t in range(day, day + horizon):
        if flagged and adv["exploited_day"] <= t:
            x = 10.0
        elif flagged:
            x = 1.0
        else:
            x = 1.0 + 9.0 * _p_exploited_by(adv, day, t)
        out.append(out[-1] + x)
    return out


def _gap(windows, day: int) -> int:
    """Days from `day` to the deployment's next window after it (1..7)."""
    for k in range(1, 8):
        if (day + k) % 7 in windows:
            return k
    return 7


def _signatures(svc, pkg: str, running: str, rt, aids: tuple) -> list:
    """For a package at `running` exposed to advisories `aids`: the distinct outcomes of
    moving to a newer release, as (closed advisories, opened advisories, tuple, version) with
    the newest release per outcome, and only outcomes that close something."""
    cache = svc.sig_cache
    key = (pkg, running, len(svc.release_list.get(pkg, ())), len(svc.by_package.get(pkg, ())),
           aids)
    hit = cache.get(key)
    if hit is not None:
        return hit
    have = set(aids)
    others = [a for a in svc.by_package.get(pkg, ()) if a not in have]
    out: dict = {}
    for t, v in svc.release_list.get(pkg, ()):
        if t <= rt:
            continue
        closed = tuple(a for a in aids if not inside_t(svc.advisories[a], t))
        if not closed:
            continue
        opened = tuple(a for a in others if inside_t(svc.advisories[a], t))
        out[(closed, opened)] = (t, v)
    res = [(c, o, t, v) for (c, o), (t, v) in out.items()]
    if len(cache) > CACHE_LIMIT:
        cache.clear()
    cache[key] = res
    return res


def make_plan(svc, day: int, slots: int) -> list:
    if slots <= 0:
        return []
    from core import vt  # pylint: disable=import-outside-toplevel
    prefixes: dict = {}

    def prefix(aid, horizon):
        k = (aid, horizon)
        p = prefixes.get(k)
        if p is None:
            p = prefixes[k] = _prefix(svc.advisories[aid], day, horizon)
        return p

    ranked = []
    for dep_id, dep in svc.deployments.items():
        if day % 7 not in dep["windows"]:
            continue
        mine = svc.dep_exp.get(dep_id)
        if not mine:
            continue
        by_pkg: dict = {}
        for e in mine.values():
            by_pkg.setdefault(e["package"], []).append(e)
        crit = dep["criticality"]
        horizon = max(_gap(dep["windows"], day), LOOKAHEAD)
        for pkg, exps in by_pkg.items():
            running = exps[0]["version"]
            aids = tuple(sorted(e["advisory_id"] for e in exps))
            sigs = _signatures(svc, pkg, running, vt(running), aids)
            if not sigs:
                continue
            gain = {}
            for e in exps:
                aid = e["advisory_id"]
                s = prefix(aid, horizon)
                k0 = min(max(e["fix_by"] + 1 - day, 0), horizon)
                gain[aid] = crit * svc.advisories[aid]["severity"] * (
                    s[k0] + 5 * (s[horizon] - s[k0]))
            best = None
            for closed, opened, t, v in sigs:
                net = 0.0
                for a in closed:
                    net += gain[a]
                for a in opened:
                    net -= crit * svc.advisories[a]["severity"] * prefix(a, horizon)[horizon]
                if best is None or (net, t) > (best[0], best[1]):
                    best = (net, t, v)
            ranked.append((-best[0], dep_id, pkg, best[2]))
    ranked.sort()
    return [{"deployment_id": d, "package": p, "version": v} for _, d, p, v in ranked[:slots]]
