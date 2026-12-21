# Stage 3 — checker summary (updated per commit)

Checks: `s3_checks.py` (requires, via incl. cycles and a random oracle, worked example, rules 3/4, as_of errors/history/semantics), `s3_import.py`
(stage-2 export -> stage 3, as_of floor, kill -9), `s3_scale.py` (180-day quarter, as_of reads, kill -9), stage-2 and stage-1 suites on stage 3 (`S3STRIP`), `loss_run3.py`
(world_3: service plans + as_of audit of every day; baseline = stage-3 starting policy written from the spec text), `run_s3.sh`, `run_s3_import.sh`, `run_loss3.sh`.

## cd48cc6 (S3-T1, T3, T4; planner still stage 2) — informational
T1/T3/T4 checks pass; T2 checks fail as expected; simulator as_of audit (standard seed 1, all 90 days) passes; restart to healthy 21.6 s at 180-day volume.

## fc0ad8d (S3-T1..T5) — REJECT (1 of 3)
- FAIL: plans exceed 1 s at full volume (`run_s3.sh ... scale scale3`: 6 plans of 1.03-1.61 s with slots=100 over a 180-day quarter; slots=1000 plan 0.90 s, slowest 0.98 s).
- PASS otherwise: stage-3 checks 12/12, stage-2 on 3 42/42, stage-1 on 3 111/111, restart/state, imports (stage-1, stage-2), as_of floor survives kill -9, simulator audit all days
  (standard seeds 1-3, shared and staggered seed 1), loss 570,542,493 -> 247,875,816 (-56.6%) standard seeds 1-3.

## Lead's stage-3 re-read items on fc0ad8d — all PASS
1 requires validation (11 items, own package, package twice, bad package names, bound not in grammar or not ordered, unknown field in requirement/range/release): `req.validation`, `req.unknown_fields`.
2 via `[]` for packages reachable only through a cycle: `via.ecosystems_and_cycles`.
3 as_of above highest / non-integer 422, limit/after error reported first, another team's deployment 404: `asof.errors`, `asof.limit_error_wins`.
4 summary as_of uses that day's criticality before and after a change: `asof.explicit_semantics`.

## 30a3979e6e8eef358e641b8d459e7c0291571770 (S3-T1..T5) — ACCEPT
Fix over fc0ad8d: planner work bounded (wall-clock budgets). Clean clone, internal network, 2 CPU / 3 GiB:
- stage-3 checks 14/14; stage-2 on 3 42/42; stage-1 on 3 111/111; restart and state (kill -9, export/import) pass; imports of stage-2 and stage-1 exports pass incl. as_of floor after kill -9.
- scale: plan slots=1000 0.30 s, slowest plan 0.35 s, no request >1 s, restart 1.7 s state identical; scale3 (180 days): no request >1 s (was six plans of 1.03-1.61 s), as_of reads identical after kill -9, restart 19.8 s.
- harness `--stage 3 --mode isolated` (s3-02): stages 1, 2, 3 pass.
- world_3 simulator audit of every day (rules 3/4, via, as_of), standard seeds 1-3: loss 570,542,493 (checker-built baseline) -> 253,117,223 (-55.6%).
- planted faults: 11 planted (requires limit 11, as_of above highest, overdue >=, exploited <, via not transitive, rule-3 "on" dropped, rule-3 unrun requirement treated as holding, own package allowed, slow plan, history off by one, import floor lost), 11 caught (the floor fault by `s3_import.py`, the slow plan by the 1 s rule); one of my own plants (a broken slow-plan patch that gave 500s) was redone. Throwaway copy deleted.
