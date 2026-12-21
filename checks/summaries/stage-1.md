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
