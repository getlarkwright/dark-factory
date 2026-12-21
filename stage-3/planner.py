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
import time

LOOKAHEAD = 5        # days of loss counted at least, whatever the next window is
EXPLOIT_MEAN = 10.0  # mean days from publication to exploitation of an exploited advisory
CACHE_LIMIT = 200000
SEARCH_BUDGET = 0.10  # seconds a plan may spend on repair searches in the candidate phase
CANDIDATE_BUDGET = 0.25  # seconds for building candidates at all
FILL_BUDGET = 0.15   # further seconds for the exact fill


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


_USERS: dict = {}   # deployment id -> {package: [(holder, its requirement range)]}; per plan


def _users(svc, d):
    """For a deployment: which running packages require each package, at what range."""
    u = _USERS.get(id(d))
    if u is None:
        u = _USERS[id(d)] = {}
        rr = svc.rel_req
        for pk, vk in d["pkeys"].items():
            for dep, rng in rr.get((pk, vk), ()):
                u.setdefault(dep, []).append((pk, rng))
    return u


def _holds(v, rng):
    lo, hi = rng
    return v is not None and (lo is None or not v < lo) and (hi is None or v < hi)


def _broken(svc, d, moves: dict):
    """The first requirement that does not hold once `moves` ({pk: version key}) are carried
    out on deployment `d` together, as (holder, dep, range), or None (rule 3): a requirement
    of a moved package, or on a moved package."""
    run = d["pkeys"]
    rr = svc.rel_req
    for pk, vk in moves.items():
        for dep, rng in rr.get((pk, vk), ()):
            v = moves.get(dep)
            if v is None:
                v = run.get(dep)
            if not _holds(v, rng):
                return pk, dep, rng
    users = _users(svc, d)
    for dep in moves:
        for holder, rng in users.get(dep, ()):
            if holder not in moves and not _holds(moves[dep], rng):
                return holder, dep, rng
    return None


def _newer(svc, d, pk, taken: dict, closing=None):
    """Released, un-yanked versions of a package `d` runs that are newer than it, newest
    first, as [(key, text)]."""
    running = d["pkeys"].get(pk)
    if running is None:
        return []
    gone = svc.yanked.get(pk, ())
    return [(k, t) for k, t in reversed(svc.release_list.get(pk, ()))
            if k > running and k not in gone]


def _search(svc, d, base: dict, chosen: dict, limit: int, nodes: list, width, fits):
    """Depth-first repair: add upgrades until every requirement holds. `base` are moves
    already in the plan (not to be changed), `chosen` the ones being added. Returns the added
    moves ({pk: (key, text)}) or None. `fits(moves)` says whether the cost is acceptable."""
    if nodes[0] <= 0 or time.monotonic() > nodes[1]:
        return None
    nodes[0] -= 1
    moves = {**base, **{p: v[0] for p, v in chosen.items()}}
    if not fits(chosen):
        return None
    problem = _broken(svc, d, moves)
    if problem is None:
        return chosen
    if len(chosen) >= limit:
        return None
    holder, dep, (lo, hi) = problem
    options = []
    if dep not in moves:
        n = 0
        for k, t in _newer(svc, d, dep, moves):
            if (lo is None or k >= lo) and (hi is None or k < hi):
                options.append((dep, k, t))
                n += 1
                if width and n >= width:
                    break
    if holder not in moves:
        for n, (k, t) in enumerate(_newer(svc, d, holder, moves)):
            if width and n >= width:
                break
            options.append((holder, k, t))
    for pk, k, t in options:
        found = _search(svc, d, base, {**chosen, pk: (k, t)}, limit, nodes, width, fits)
        if found:
            return found
    return None


def make_plan(svc, day: int, slots: int, legacy=0) -> list:
    """Upgrades of one wren/heron/crane package to one version share a slot; every plain
    upgrade takes its own. Upgrades of a deployment are carried out together, so requirements
    of and on an upgraded package must hold (rule 3); a *bundle* is such a set of upgrades of
    one deployment."""
    import heapq  # pylint: disable=import-outside-toplevel
    if slots <= 0:
        return []
    t0 = time.monotonic()
    _USERS.clear()
    prefixes: dict = {}

    def prefix(aid, horizon):
        k = (aid, horizon)
        p = prefixes.get(k)
        if p is None:
            p = prefixes[k] = _prefix(svc.advisories[aid], day, horizon)
        return p

    advs = svc.advisories
    info = {}          # dep -> (deployment, crit, horizon, {pk: [exposures]})
    for dep_id, dep in svc.deployments.items():
        if day % 7 not in dep["windows"] or svc.frozen(dep_id, day):
            continue
        mine = svc.dep_exp.get(dep_id)
        if not mine:
            continue
        by_pkg: dict = {}
        for e in mine.values():
            by_pkg.setdefault(e["pk"], []).append(e)
        info[dep_id] = (dep, dep["criticality"], max(_gap(dep["windows"], day), LOOKAHEAD),
                        by_pkg)

    def net_for(dep_id, pk, vkey):
        """Expected loss avoided by moving `pk` of the deployment to `vkey`."""
        dep, crit, horizon, by_pkg = info[dep_id]
        total = 0.0
        closed = {e["advisory_id"]: e for e in by_pkg.get(pk, ())}
        for aid in svc.by_package.get(pk, ()):
            adv = advs[aid]
            now = aid in closed
            then = svc.inside(adv, vkey)
            if now and not then:
                e = closed[aid]
                s = prefix(aid, horizon)
                k0 = min(max(e["fix_by"] + 1 - day, 0), horizon)
                total += crit * adv["severity"] * (s[k0] + 5 * (s[horizon] - s[k0]))
            elif then and not now:
                total -= crit * adv["severity"] * prefix(aid, horizon)[horizon]
        return total

    def unit_of(dep_id, pk, vkey):
        return (pk, vkey) if pk[0] != "plain" else (pk, dep_id)

    def make_fits(dep_id, base, used, budget):
        def fits(chosen):
            new = {unit_of(dep_id, p, v[0]) for p, v in chosen.items()}
            return len(new - used) <= budget
        return fits

    # ---- candidate bundles -----------------------------------------------------------
    cands = []   # (value, frozenset(units), dep_id, {pk: (vkey, text)})
    out_of_time = False
    for dep_id, (dep, crit, horizon, by_pkg) in info.items():
        if out_of_time:
            break
        for pk, exps in by_pkg.items():
            if time.monotonic() - t0 > CANDIDATE_BUDGET:
                out_of_time = True
                break
            running = dep["pkeys"][pk]
            aids = tuple(sorted(e["advisory_id"] for e in exps))
            sigs = _signatures(svc, pk, running, aids)
            best = None
            for closed, opened, _nk, _nt, members in sigs:
                for vkey in sorted(members, reverse=True):
                    if _broken(svc, dep, {pk: vkey}) is None:
                        found = {pk: (vkey, members[vkey])}
                        break
                else:
                    if time.monotonic() - t0 > SEARCH_BUDGET:
                        continue
                    nodes = [60, t0 + SEARCH_BUDGET]
                    found = _search(svc, dep, {}, {pk: max(members.items())[:1] + ()}
                                    if False else {pk: (max(members), members[max(members)])},
                                    3, nodes, 3, lambda c: True)
                if not found:
                    continue
                val = sum(net_for(dep_id, p, v[0]) for p, v in found.items())
                if best is None or val > best[0]:
                    best = (val, found)
            if best is not None:
                units = frozenset(unit_of(dep_id, p, v[0]) for p, v in best[1].items())
                cands.append((best[0], units, dep_id, best[1]))

    # ---- choose by value per slot ----------------------------------------------------
    supers: dict = {}
    for val, units, dep_id, moves in cands:
        sup = supers.setdefault(units, [0.0, []])
        sup[0] += val
        sup[1].append((dep_id, moves))
    chosen_units: set = set()
    plan: dict = {}              # dep -> {pk: (vkey, text)}
    out = []
    index: dict = {}
    for units in supers:
        for u in units:
            index.setdefault(u, []).append(units)
    heap, stamp = [], {}

    def push(units):
        sup = supers[units]
        marginal = len(units - chosen_units)
        stamp[units] = stamp.get(units, 0) + 1
        ratio = sup[0] / marginal if marginal else float("inf")
        heapq.heappush(heap, (-ratio if ratio != float("inf") else -1e300 + sup[0] * 0,
                              sorted(map(str, units)), stamp[units], units))

    for units in supers:
        push(units)
    done_supers: set = set()
    while heap and len(chosen_units) < slots:
        _, _, st, units = heapq.heappop(heap)
        if units in done_supers or st != stamp[units]:
            continue
        marginal = len(units - chosen_units)
        if len(chosen_units) + marginal > slots:
            continue
        done_supers.add(units)
        for dep_id, moves in sorted(supers[units][1], key=lambda m: m[0]):
            cur = plan.get(dep_id, {})
            if set(cur) & set(moves):
                continue
            both = {**{p: v[0] for p, v in cur.items()}, **{p: v[0] for p, v in moves.items()}}
            if cur and _broken(svc, info[dep_id][0], both) is not None:
                continue
            plan.setdefault(dep_id, {}).update(moves)
            for p, v in moves.items():
                chosen_units.add(unit_of(dep_id, p, v[0]))
        for u in units:
            for other in index[u]:
                if other not in done_supers:
                    push(other)

    # ---- fill: any bundle that fits the slots left (rule 4) ------------------------------
    if len(chosen_units) < slots:
        pending = []
        for dep_id, (dep, crit, horizon, by_pkg) in info.items():
            for pk, exps in by_pkg.items():
                for e in exps:
                    pending.append((dep_id, pk, e))
        budget_nodes = [4000, time.monotonic() + FILL_BUDGET]
        progress = True
        failed: set = set()
        while progress and len(chosen_units) < slots and budget_nodes[0] > 0 \
                and time.monotonic() < budget_nodes[1]:
            progress = False
            for dep_id, pk, e in pending:
                if len(chosen_units) >= slots or budget_nodes[0] <= 0 \
                        or time.monotonic() > budget_nodes[1]:
                    break
                cur = plan.get(dep_id, {})
                if pk in cur or (dep_id, pk, tuple(sorted((p, v[0]) for p, v in cur.items()))) \
                        in failed:
                    continue
                dep = info[dep_id][0]
                base = {p: v[0] for p, v in cur.items()}
                adv = advs[e["advisory_id"]]
                running = dep["pkeys"][pk]
                targets = [(k, t) for k, t in _newer(svc, dep, pk, base)
                           if not svc.inside(adv, k)]
                found = None
                fits = make_fits(dep_id, base, chosen_units, slots - len(chosen_units))
                for k, t in targets:
                    found = _search(svc, dep, base, {pk: (k, t)}, 6, budget_nodes, 0, fits)
                    if found:
                        break
                if not found:
                    failed.add((dep_id, pk, tuple(sorted((p, v[0]) for p, v in cur.items()))))
                    continue
                for p, v in found.items():
                    chosen_units.add(unit_of(dep_id, p, v[0]))
                plan.setdefault(dep_id, {}).update(found)
                progress = True

    for dep_id in sorted(plan):
        for pk in sorted(plan[dep_id]):
            out.append({"deployment_id": dep_id, "ecosystem": pk[0], "package": pk[1],
                        "version": plan[dep_id][pk][1]})
    return out
