# Stage 2 — checker summary (updated per commit)

Checks: `s2_checks.py` (ecosystems, 4 grammars, every order via chains, same version, text as written, shared slots, yanks, freezes, non-string probe),
`s2_world.py` (oracle replay, 5 seeds), `s2_import.py` (stage-1 export from a2cd157 -> stage-2 import, byte-for-byte replays, kill -9), `s2_dashboard.py`
(headless Chromium, screenshots), `s2_versions.py` (independent version comparators), stage-1 suite on stage 2 (`S2STRIP=1`), scale/restart scripts, `run_s2.sh`, `run_s2_dash.sh`, `run_s2_import.sh`, `run_loss.sh`.
Harness: `.venv/bin/python -m harness run --track exposure --repo <clean clone> --stage 2 --mode isolated --out .../s2-NN`.

## 965b8c0 (S2-T1..T4) — REJECT (1 of 3)
- FAIL: a version that is a JSON list/object (`[]`, `{}`) gives 500 on release, scan, range bound and yank; must be 422. Stage-1 suite on stage 2 also catches it (val.field_mutations, val.version_format).
- PASS otherwise: 36/37 stage-2 checks, 109/111 stage-1-on-stage-2 (same defect), scale (slowest request 0.40 s, restart 3.9 s with identical state), small-world kill -9, import of the stage-1 export (23 responses byte for byte, survives kill -9), dashboard 17/19 (2 were over-strict checks, dropped; phone width overflows the table, not a requirement), harness stage 2 isolated pass (s2-01).

## f59eddb97884cccd5da3df96a7bd4b6bb1b857ef (S2-T1..T5) — ACCEPT
Diff vs 965b8c0 in product code: `stage-2/versions.py` only (type check of ecosystem/text before the lru_cache). Stage 1 untouched (still a2cd157).
Planner read: ranks (deployment, package) pairs by modelled expected loss from the spec's `likelihood`; no sample-specific constants or inputs.
Run from a clean clone, container on an internal network (no outbound), 2 CPU / 3 GiB:
- stage-2 checks 37/37; stage-1 suite on stage 2 111/111 (the non-string defect is fixed, all 80 non-string cases are 422).
- scale: slowest request 0.40 s (400 mixed, 50 threads), plan slots=1000 0.41 s, 180 daily plans fine; full-volume kill -9 restart to healthy 2.2 s, state identical (VERIFY-SCALE PASS); small-world kill -9 pass.
- import of the a2cd157 export: 23 replays byte for byte, survives kill -9.
- dashboard 18/18 in headless Chromium (screenshots in chk-f59d/shots); phone width table overflow is informational only.
- harness `--stage 2 --mode isolated` (out s2-03): stage 1 pass, stage 2 pass (stage 3 expected fail, ignored).
- S2-T5, world_2 seeds 1-3 (checker-built baseline `loss_base2.py`, written from spec "A starting policy" + stage-1 §14; plans checked each day by the simulator for rules 3/4, windows, freezes, yanks):
  baseline 86,292,676 / 33,545,621 / 54,541,659 = 174,379,956; planner 37,524,289 / 14,860,084 / 19,553,925 = 71,938,298 (-58.7%). Matches the builder's figures exactly.
Planted-fault count: not run for this commit (done at stage review when lead asks).
