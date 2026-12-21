# Stage 1 — checker summary (updated per commit)

Checks: `checks/s1_contract.py`, `s1_domain.py` (104 functional checks, each naming its requirement sentence),
`s1_scale.py` (spec data volume, 50 in flight, 180 plan days), `s1_restart.py` (kill -9 with and without write load),
`run_s1.sh` (clones commit, builds, runs on an `--internal` network with 2 CPU / 3 GiB, checks from a second container).
Harness: `python -m harness run --track exposure --repo <clean clone> --stage 1 --out /home/larkwright/df/band-work/checks/s1-NN` (kept: s1-01, s1-02).

## 991662c (S1-T4 head; contains T1-T3) — REJECT
- Functional 104/104 PASS; harness stage 1 PASS (s1-02); no outbound (no DNS, no route); kill -9 restart and kill-under-write-load PASS (1559 acked writes all present, replayed identically).
- FAIL §2 "start to first healthy response 60 s": after the full-volume run (3000 releases, 600 advisories, 300x30 scans, 180 daily plans), `docker kill` + `docker start` took 103.9 s to healthy. Replay re-runs every plan through the planner.
- FAIL §2 "per-request timeout 1 s": POST /plans (slots 100) 1.017 s at ~20k open exposures; with 50 in flight, mixed GET /summary, /exposures, /deployments, POST /releases up to 1.75 s.
- Planted-fault stage review: not yet requested.

## a2cd157d87a8f79dd50aef3078f6b99fe2b277d5 — ACCEPT (T1 scope re-run, T2, T3, T4)
- `run_s1.sh a2cd157` three times (chk-t5a, t5b, t5d): functional 104/104, no request over 1 s; 400 mixed requests with 50 threads max 0.20-0.35 s; plan slots=1000 0.42 s, slowest of 180 daily plans 0.35 s; seq GET /summary 1 ms.
- Full-volume kill -9 restart to healthy: 3.3 / 2.1 / 3.6 s (limit 60 s); summary, every exposure, export and plan-per-day answers identical after restart (verify_scale PASS).
- kill -9 and kill under write load: PASS (1469-1559 acked writes survive, replay identically). No DNS and no route out.
- Harness stage 1 on clean clone, isolated mode: pass (s1-03). Diff read: no special-cased inputs; plan replay applies journalled upgrades; running aggregates updated on open/close/exploit/criticality change.
- Loss, world_1 seeds 1-3 (`checks/loss_run.py`, run by me): 7c90b27 222,951,335 -> a2cd157 103,156,367 (-53.7%). Matches builder's figures.
- Planted-fault review: not yet requested.

## S1-T5 (re-read gaps) on a2cd157 — all 8 items PASS
`./checks/run_t5.sh a2cd157 t5h` (chk-t5h): t5.1 reset uniqueness/empty (18 cases, state unchanged), t5.2 unknown team (4 cases), item 3 kill -9 right after reset and right after import (state, highest day, key replays, tokens survive; again after a second kill), t5.4 20 concurrent identical retries on each of 7 endpoints (one effect, identical responses) and concurrent plans for one day (one 201, one 409), t5.5 replaced-token reuse, t5.6 slots=0 / no-window day / never-scanned deployment, t5.7 `after` on a non-existent exposure and limit=500 paging over 1,200 exposures (3 pages, each once), t5.8 same key by feed/scanner/ops.
(Earlier T5 runs failed only because of my own check bugs: stale day, a non-id character, a tuple/list compare; fixed in the checks.)

## Stage review — planted faults (a2cd157 copy outside the repo, deleted afterwards)
Planted 10, caught 10: slots limit 1001 (plan.shape_and_bounds), exposures limit 501 (exp.param_errors), missing already_exploited (2 checks), unsorted global exposure list (8), stale_time boundary `<=` (95), overdue `>=` (exp.overdue_boundary, random world), slow plan 1.3 s at slots>=1000 (9 requests over 1 s, run exits 1), fix_by band 91 (6), window day%6 (9), idempotency memory lost on restart (restart post FAIL; functional suite alone does not catch it, the restart script does). Harness stage 1 `--mode isolated` on clean clone of a2cd157: pass (s1-03).
