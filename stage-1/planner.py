"""Daily patch planner. Baseline: the starting policy of the requirements (§14)."""
from __future__ import annotations


def closers(svc, e: dict, adv: dict) -> list:
    """Released versions newer than the one running that lie outside every range of `adv`,
    oldest first."""
    from core import vt  # pylint: disable=import-outside-toplevel
    running = vt(e["version"])
    return [v for t, v in svc.release_list.get(e["package"], ())
            if t > running and not svc.inside(adv, v)]


def make_plan(svc, day: int, slots: int) -> list:
    rows = []
    for (dep_id, adv_id), e in svc.exposures.items():
        d = svc.deployments[dep_id]
        if day % 7 not in d["windows"]:
            continue
        adv = svc.advisories[adv_id]
        found = closers(svc, e, adv)
        if found:
            rows.append((-svc.weight(e, day), dep_id, adv_id, found[0], e["package"]))
    rows.sort()
    chosen, used = [], set()
    for _, dep_id, _adv, version, pkg in rows:
        if len(chosen) >= slots:
            break
        if (dep_id, pkg) in used:
            continue
        used.add((dep_id, pkg))
        chosen.append({"deployment_id": dep_id, "package": pkg, "version": version})
    return chosen
