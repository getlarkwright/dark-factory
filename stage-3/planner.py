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


def _signatures(svc, pk, running, aids: tuple) -> list:
    """For a package at version key `running`, exposed to advisories `aids`: the distinct
    outcomes of moving to a newer, un-yanked release, as (closed advisories, opened
    advisories, newest version key, its text, {version key: text of every version with that
    outcome}); only outcomes that close something."""
    cache = svc.sig_cache
    key = (pk, running, svc.pkg_rev.get(pk, 0), aids)
    hit = cache.get(key)
    if hit is not None:
        return hit
    advs = svc.advisories
    have = set(aids)
    others = [a for a in svc.by_package.get(pk, ()) if a not in have]
    gone = svc.yanked.get(pk, ())
    out: dict = {}
    for vkey, text in svc.release_list.get(pk, ()):
        if vkey <= running or vkey in gone:
            continue
        closed = tuple(a for a in aids if not svc.inside(advs[a], vkey))
        if not closed:
            continue
        opened = tuple(a for a in others if svc.inside(advs[a], vkey))
        cls = out.setdefault((closed, opened), {})
        cls[vkey] = text
    res = []
    for (closed, opened), members in out.items():
        newest = max(members)
        res.append((closed, opened, newest, members[newest], members))
    if len(cache) > CACHE_LIMIT:
        cache.clear()
    cache[key] = res
    return res


def make_plan(svc, day: int, slots: int, legacy: bool = False) -> list:
    """Upgrades of one wren/heron/crane package to one version share a slot; every plain
    upgrade takes its own. A slot is a *unit*: (package, version) or one plain pair."""
    if slots <= 0:
        return []
    prefixes: dict = {}

    def prefix(aid, horizon):
        k = (aid, horizon)
        p = prefixes.get(k)
        if p is None:
            p = prefixes[k] = _prefix(svc.advisories[aid], day, horizon)
        return p

    pairs = []
    for dep_id, dep in svc.deployments.items():
        if day % 7 not in dep["windows"]:
            continue
        mine = svc.dep_exp.get(dep_id)
        if not mine or svc.frozen(dep_id, day):
            continue
        by_pkg: dict = {}
        for e in mine.values():
            by_pkg.setdefault(e["pk"], []).append(e)
        crit = dep["criticality"]
        horizon = max(_gap(dep["windows"], day), LOOKAHEAD)
        for pk, exps in by_pkg.items():
            running = dep["pkeys"][pk]
            aids = tuple(sorted(e["advisory_id"] for e in exps))
            sigs = _signatures(svc, pk, running, aids)
            if not sigs:
                continue
            gain = {}
            for e in exps:
                aid = e["advisory_id"]
                s = prefix(aid, horizon)
                k0 = min(max(e["fix_by"] + 1 - day, 0), horizon)
                gain[aid] = crit * svc.advisories[aid]["severity"] * (
                    s[k0] + 5 * (s[horizon] - s[k0]))
            nets = []
            for closed, opened, _nk, _nt, _members in sigs:
                net = 0.0
                for a in closed:
                    net += gain[a]
                for a in opened:
                    net -= crit * svc.advisories[a]["severity"] * prefix(a, horizon)[horizon]
                nets.append(net)
            best = max(range(len(sigs)), key=lambda i: (nets[i], sigs[i][2]))
            pairs.append((dep_id, pk, sigs, nets, best))

    units: dict = {}
    for i, (dep_id, pk, sigs, nets, best) in enumerate(pairs):
        ukey = (pk, sigs[best][2]) if pk[0] != "plain" else (pk, dep_id)
        u = units.get(ukey)
        if u is None:
            u = units[ukey] = [0.0, []]
        u[0] += nets[best]
        u[1].append(i)
    order = sorted(units.items(), key=lambda kv: (-kv[1][0], kv[0][0], str(kv[0][1])))
    chosen = order[:slots]
    out, taken, versions = [], set(), {}
    for ukey, (_value, members) in chosen:
        for i in sorted(members, key=lambda j: pairs[j][0]):
            dep_id, pk, sigs, nets, best = pairs[i]
            out.append((dep_id, pk, sigs[best][3]))
            taken.add(i)
        if ukey[0][0] != "plain":
            versions.setdefault(ukey[0], []).append(ukey[1])
    # pairs left out may still join a chosen version of their package at no cost
    for i, (dep_id, pk, sigs, nets, _best) in enumerate(pairs):
        if i in taken or pk not in versions:
            continue
        pick = None
        for vkey in versions[pk]:
            for j, sig in enumerate(sigs):
                if vkey in sig[4] and (pick is None or nets[j] > pick[0]):
                    pick = (nets[j], sig[4][vkey])
        if pick is not None:
            out.append((dep_id, pk, pick[1]))
    return [{"deployment_id": d, "ecosystem": pk[0], "package": pk[1], "version": v}
            for d, pk, v in out]
